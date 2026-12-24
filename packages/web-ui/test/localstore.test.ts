/**
 * Local persistence tests (recent rooms + encrypted archive). IndexedDB
 * is stubbed with a minimal in-memory fake covering the surface
 * localstore.ts uses (open/upgrade, get/put/getAll/clear, key ranges,
 * transaction completion) — WebCrypto is the real Node one, so the
 * AES-GCM sealing path is exercised for real.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  addRecentRoom,
  archiveGetAll,
  archivePut,
  getRecentRooms,
  markRecentRoomDead,
} from '../src/sender/localstore.js';

interface FakeRange {
  lower: string;
  upper: string;
}

interface FakeRowStore {
  rows: Map<string, unknown>;
  keyPath: string | null;
}

class FakeRequest {
  result: unknown = undefined;
  error: Error | null = null;
  onsuccess: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onupgradeneeded: (() => void) | null = null;
}

class FakeTransaction {
  pending = 0;
  oncomplete: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(
    private readonly stores: Map<string, FakeRowStore>,
    private readonly names: string[],
  ) {}

  objectStore(name: string): FakeObjectStore {
    const store = this.stores.get(name);
    if (!store || !this.names.includes(name)) throw new Error(`no object store ${name}`);
    return new FakeObjectStore(store, this);
  }
}

class FakeObjectStore {
  constructor(
    private readonly store: FakeRowStore,
    private readonly tx: FakeTransaction,
  ) {}

  private track(req: FakeRequest, run: () => void): FakeRequest {
    this.tx.pending += 1;
    queueMicrotask(() => {
      try {
        run();
        req.onsuccess?.();
      } catch (e) {
        req.error = e as Error;
        req.onerror?.();
      } finally {
        this.tx.pending -= 1;
        if (this.tx.pending === 0) this.tx.oncomplete?.();
      }
    });
    return req;
  }

  get(key: string): FakeRequest {
    const req = new FakeRequest();
    return this.track(req, () => {
      req.result = this.store.rows.get(key) ?? undefined;
    });
  }

  put(value: unknown, key?: string): FakeRequest {
    const req = new FakeRequest();
    return this.track(req, () => {
      const derived = this.store.keyPath
        ? String((value as Record<string, unknown>)[this.store.keyPath])
        : undefined;
      const k = key ?? derived;
      if (!k) throw new Error('DataError: no key resolved for put()');
      this.store.rows.set(k, value);
      req.result = k;
    });
  }

  getAll(range?: FakeRange): FakeRequest {
    const req = new FakeRequest();
    return this.track(req, () => {
      req.result = [...this.store.rows.entries()]
        .filter(([k]) => !range || (k >= range.lower && k <= range.upper))
        .map(([, v]) => v);
    });
  }

  clear(): FakeRequest {
    const req = new FakeRequest();
    return this.track(req, () => {
      this.store.rows.clear();
    });
  }
}

class FakeDB {
  readonly stores = new Map<string, FakeRowStore>();
  upgraded = false;
  readonly objectStoreNames = { contains: (name: string): boolean => this.stores.has(name) };

  createObjectStore(name: string, opts?: { keyPath?: string }): void {
    this.stores.set(name, { rows: new Map(), keyPath: opts?.keyPath ?? null });
  }

  transaction(...names: string[]): FakeTransaction {
    return new FakeTransaction(this.stores, names);
  }

  close(): void {}
}

/** Stub indexedDB + IDBKeyRange; returns the live stores for raw inspection. */
function installFakeIdb(): Map<string, FakeRowStore> {
  const db = new FakeDB();
  vi.stubGlobal('indexedDB', {
    open(_name: string, _version: number): FakeRequest {
      const req = new FakeRequest();
      queueMicrotask(() => {
        if (!db.upgraded) {
          db.upgraded = true;
          req.result = db;
          req.onupgradeneeded?.();
        }
        req.result = db;
        req.onsuccess?.();
      });
      return req;
    },
  });
  vi.stubGlobal('IDBKeyRange', {
    bound: (lower: string, upper: string): FakeRange => ({ lower, upper }),
  });
  return db.stores;
}

describe('recent rooms (localstore)', () => {
  beforeEach(() => installFakeIdb());
  afterEach(() => vi.unstubAllGlobals());

  it('caps at 5, dedupes, most recent first', async () => {
    for (const c of ['AAAAAA', 'BBBBBB', 'CCCCCC', 'DDDDDD', 'EEEEEE', 'FFFFFF', 'GGGGGG']) {
      await addRecentRoom(c);
    }
    expect((await getRecentRooms()).map((r) => r.code)).toEqual([
      'GGGGGG',
      'FFFFFF',
      'EEEEEE',
      'DDDDDD',
      'CCCCCC',
    ]);
    await addRecentRoom('CCCCCC');
    expect((await getRecentRooms()).map((r) => r.code)).toEqual([
      'CCCCCC',
      'GGGGGG',
      'FFFFFF',
      'EEEEEE',
      'DDDDDD',
    ]);
  });

  it('markRecentRoomDead strikes the chip; a new join revives it', async () => {
    await addRecentRoom('AAAAAA');
    await markRecentRoomDead('AAAAAA');
    const dead = await getRecentRooms();
    expect(dead[0].code).toBe('AAAAAA');
    expect(dead[0].alive).toBe(false);
    await addRecentRoom('AAAAAA');
    const alive = await getRecentRooms();
    expect(alive[0].alive).toBe(true);
  });

  it('ignores non-room-code garbage', async () => {
    await addRecentRoom('javascript:alert(1)');
    await archivePut({ code: 'javascript:alert(1)', seq: 1, senderId: 'x', ts: 1, text: 's' });
    expect(await getRecentRooms()).toEqual([]);
    expect(await archiveGetAll('javascript:alert(1)')).toEqual([]);
  });

  it('degrades to a no-op without IndexedDB', async () => {
    vi.stubGlobal('indexedDB', undefined);
    await expect(addRecentRoom('AAAAAA')).resolves.toBeUndefined();
    await expect(markRecentRoomDead('AAAAAA')).resolves.toBeUndefined();
    await expect(archivePut({ code: 'AAAAAA', seq: 1, senderId: 'd', ts: 1, text: 't' })).resolves.toBeUndefined();
    expect(await getRecentRooms()).toEqual([]);
    expect(await archiveGetAll('AAAAAA')).toEqual([]);
  });
});

describe('encrypted message archive (localstore)', () => {
  let stores: Map<string, FakeRowStore>;
  beforeEach(() => {
    stores = installFakeIdb();
  });
  afterEach(() => vi.unstubAllGlobals());

  it('roundtrips decrypted entries, ascending by seq', async () => {
    await archivePut({ code: 'ABCDEF', seq: 2, senderId: 'dev2', ts: 20, text: 'hello two' });
    await archivePut({ code: 'ABCDEF', seq: 1, senderId: 'dev1', ts: 10, text: 'hello one' });
    await archivePut({ code: 'ABCDEF', seq: 3, senderId: 'dev3', ts: 30, text: 'hello three' });
    const msgs = await archiveGetAll('ABCDEF');
    expect(msgs.map((m) => m.seq)).toEqual([1, 2, 3]);
    expect(msgs[1]).toMatchObject({ senderId: 'dev2', ts: 20, text: 'hello two' });
  });

  it('stores rows encrypted at rest — no plaintext, only iv/ct', async () => {
    await archivePut({ code: 'ABCDEF', seq: 1, senderId: 'dev1', ts: 10, text: 'top secret payload' });
    const archiveRows = [...(stores.get('archive')?.rows.values() ?? [])];
    expect(archiveRows.length).toBe(1);
    const raw = JSON.stringify(archiveRows);
    expect(raw).not.toContain('top secret payload');
    expect(raw).toContain('"iv"');
    expect(raw).toContain('"ct"');
    const roundtripped = await archiveGetAll('ABCDEF');
    expect(roundtripped[0].text).toBe('top secret payload');
  });

  it('overwrites the same (code, seq) — no duplicates', async () => {
    await archivePut({ code: 'ABCDEF', seq: 1, senderId: 'dev1', ts: 10, text: 'first' });
    await archivePut({ code: 'ABCDEF', seq: 1, senderId: 'dev1', ts: 10, text: 'second' });
    const msgs = await archiveGetAll('ABCDEF');
    expect(msgs.length).toBe(1);
    expect(msgs[0].text).toBe('second');
  });

  it('returns an empty list for rooms with no archive', async () => {
    await archivePut({ code: 'ABCDEF', seq: 1, senderId: 'dev1', ts: 10, text: 'x' });
    expect(await archiveGetAll('FFFFFF')).toEqual([]);
  });
});

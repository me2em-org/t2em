/**
 * Client-side local persistence for Sender: recent-rooms chips and a
 * per-room message archive, both in IndexedDB (separate `t2em-sender-local`
 * DB — the device identity keeps its own).
 *
 * Nothing here ever leaves the browser. Archive entries are stored
 * ENCRYPTED under a non-extractable device-local AES-256-GCM key (kept in
 * the same DB): the device already holds the room keys, so a lost/stolen
 * device must not leak pasted plaintext at rest either.
 *
 * Every operation degrades to a silent no-op when IndexedDB or WebCrypto
 * is unavailable (hardened browsers, test environment): persistence is a
 * convenience layer on top of the live room, never a correctness
 * dependency.
 */
import { b64uDecodeStrict, b64uEncode } from '@t2em/protocol';

/** Local literal regex — CodeQL barrier before chip navigation. */
const ROOM_CODE_RE = /^[0-9A-HJKMNP-TV-Z]{6}$/;

const DB_NAME = 't2em-sender-local';
const DB_VERSION = 1;
const RECENT_STORE = 'recent';
const ARCHIVE_STORE = 'archive';
const KV_STORE = 'kv';
const ARCHIVE_KEY_ID = 'archive-key';

/** Mirror of instant-paste's recent list: small, deduped, most recent first. */
const MAX_RECENT_ROOMS = 5;

export interface RecentRoom {
  code: string;
  /** Last time this device connected to the room. */
  ts: number;
  /** false = the relay told us the room is gone (ROOM_EXPIRED). */
  alive: boolean;
}

export interface ArchivedMessage {
  seq: number;
  senderId: string;
  ts: number;
  text: string;
  /** UI tab the entry was posted into (absent for pre-tabs entries → 1). */
  tab?: number;
}

interface ArchiveRow {
  id: string; // `${code}:${seq}`
  code: string;
  seq: number;
  iv: string;
  ct: string;
}

function hasIdb(): boolean {
  return typeof indexedDB !== 'undefined';
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(RECENT_STORE)) db.createObjectStore(RECENT_STORE);
      if (!db.objectStoreNames.contains(ARCHIVE_STORE)) db.createObjectStore(ARCHIVE_STORE, { keyPath: 'id' });
      if (!db.objectStoreNames.contains(KV_STORE)) db.createObjectStore(KV_STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB open failed'));
  });
}

function txGet<T>(db: IDBDatabase, store: string, key: IDBValidKey): Promise<T | undefined> {
  return new Promise((resolve, reject) => {
    const req = db.transaction(store, 'readonly').objectStore(store).get(key);
    req.onsuccess = () => resolve(req.result as T | undefined);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB read failed'));
  });
}

function txGetAll<T>(db: IDBDatabase, store: string, range?: IDBKeyRange): Promise<T[]> {
  return new Promise((resolve, reject) => {
    const req = db.transaction(store, 'readonly').objectStore(store).getAll(range);
    req.onsuccess = () => resolve((req.result as T[]) ?? []);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB read failed'));
  });
}

function txPut(db: IDBDatabase, store: string, value: unknown, key?: IDBValidKey): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, 'readwrite');
    tx.objectStore(store).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error('IndexedDB write failed'));
  });
}

function txReplaceAll(db: IDBDatabase, store: string, rows: Array<{ key: IDBValidKey; value: unknown }>): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, 'readwrite');
    const os = tx.objectStore(store);
    os.clear();
    for (const row of rows) os.put(row.value, row.key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error('IndexedDB write failed'));
  });
}

// --- recent rooms -------------------------------------------------------------

/** Recent rooms of THIS device, most recent first (already capped). */
export async function getRecentRooms(): Promise<RecentRoom[]> {
  if (!hasIdb()) return [];
  try {
    const db = await openDb();
    try {
      const rows = await txGetAll<RecentRoom>(db, RECENT_STORE);
      return rows
        .filter((r) => ROOM_CODE_RE.test(r.code))
        .sort((a, b) => b.ts - a.ts)
        .slice(0, MAX_RECENT_ROOMS);
    } finally {
      db.close();
    }
  } catch {
    return [];
  }
}

/** Record a successful connection (mirrors instant-paste: on room open). */
export async function addRecentRoom(code: string): Promise<void> {
  if (!hasIdb() || !ROOM_CODE_RE.test(code)) return;
  try {
    const db = await openDb();
    try {
      const rows = await txGetAll<RecentRoom>(db, RECENT_STORE);
      const next = [{ code, ts: Date.now(), alive: true }, ...rows.filter((r) => r.code !== code)].slice(
        0,
        MAX_RECENT_ROOMS,
      );
      await txReplaceAll(
        db,
        RECENT_STORE,
        next.map((r) => ({ key: r.code, value: r })),
      );
    } finally {
      db.close();
    }
  } catch {
    // local-only convenience — ignore storage failures
  }
}

/** The relay said the room is gone: keep the chip, strike it through. */
export async function markRecentRoomDead(code: string): Promise<void> {
  if (!hasIdb() || !ROOM_CODE_RE.test(code)) return;
  try {
    const db = await openDb();
    try {
      const row = await txGet<RecentRoom>(db, RECENT_STORE, code);
      if (row && row.alive) await txPut(db, RECENT_STORE, { ...row, alive: false }, code);
    } finally {
      db.close();
    }
  } catch {
    // local-only convenience — ignore storage failures
  }
}

// --- encrypted per-room archive ----------------------------------------------

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/** Non-extractable device-local AES-256-GCM key (created on first use). */
async function archiveKey(db: IDBDatabase): Promise<CryptoKey> {
  const stored = await txGet<CryptoKey>(db, KV_STORE, ARCHIVE_KEY_ID);
  if (stored) return stored;
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  await txPut(db, KV_STORE, key, ARCHIVE_KEY_ID);
  return key;
}

async function seal(key: CryptoKey, payload: object): Promise<{ iv: string; ct: string }> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, textEncoder.encode(JSON.stringify(payload)));
  return { iv: b64uEncode(iv), ct: b64uEncode(new Uint8Array(ct)) };
}

/** ArrayBuffer-backed copy — DOM BufferSource rejects SharedArrayBuffer-backed views. */
function abCopy(bytes: Uint8Array): ArrayBuffer {
  const out = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(out).set(bytes);
  return out;
}

async function unseal(key: CryptoKey, iv: string, ct: string): Promise<string> {
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: abCopy(b64uDecodeStrict(iv)) },
    key,
    abCopy(b64uDecodeStrict(ct)),
  );
  return textDecoder.decode(plain);
}

/**
 * Store a decrypted entry for one room. Same (code, seq) overwrites —
 * the archive mirrors the server-side feed ordering.
 */
export async function archivePut(msg: {
  code: string;
  seq: number;
  senderId: string;
  ts: number;
  text: string;
  tab?: number;
}): Promise<void> {
  if (!hasIdb() || !ROOM_CODE_RE.test(msg.code) || !Number.isSafeInteger(msg.seq)) return;
  try {
    const db = await openDb();
    try {
      const key = await archiveKey(db);
      const { iv, ct } = await seal(key, { senderId: msg.senderId, ts: msg.ts, text: msg.text, tab: msg.tab ?? 1 });
      const row: ArchiveRow = { id: `${msg.code}:${msg.seq}`, code: msg.code, seq: msg.seq, iv, ct };
      await txPut(db, ARCHIVE_STORE, row);
    } finally {
      db.close();
    }
  } catch {
    // local-only convenience — ignore storage failures
  }
}

/** Decrypted archived entries of one room, ascending by seq. */
export async function archiveGetAll(code: string): Promise<ArchivedMessage[]> {
  if (!hasIdb() || !ROOM_CODE_RE.test(code)) return [];
  try {
    const db = await openDb();
    try {
      const key = await archiveKey(db);
      const range = IDBKeyRange.bound(`${code}:`, `${code}:\uffff`, false, false);
      const rows = await txGetAll<ArchiveRow>(db, ARCHIVE_STORE, range);
      const out: ArchivedMessage[] = [];
      for (const row of rows) {
        try {
          const payload = JSON.parse(await unseal(key, row.iv, row.ct)) as {
            senderId: string;
            ts: number;
            text: string;
            tab?: number;
          };
          out.push({ seq: row.seq, senderId: payload.senderId, ts: payload.ts, text: payload.text, tab: payload.tab ?? 1 });
        } catch {
          // single undecryptable row (tampered/foreign key) — skip it
        }
      }
      return out.sort((a, b) => a.seq - b.seq);
    } finally {
      db.close();
    }
  } catch {
    return [];
  }
}

// --- tab preferences (local-only UI state) --------------------------------------

export interface SenderTabsPrefs {
  /** How many tabs exist, 1..SENDER_MAX_TABS. */
  tabCount: number;
  /** Custom display names keyed by tab index ("1".."5"); missing = TabN. */
  names: Record<string, string>;
}

/** Local-only tab prefs: count and per-tab display names. */
export async function getSenderTabsPrefs(): Promise<SenderTabsPrefs> {
  if (!hasIdb()) return { tabCount: 1, names: {} };
  try {
    const db = await openDb();
    try {
      const row = await txGet<SenderTabsPrefs>(db, KV_STORE, 'sender-tabs');
      if (!row) return { tabCount: 1, names: {} };
      const count = Number.isInteger(row.tabCount) && row.tabCount >= 1 && row.tabCount <= 5 ? row.tabCount : 1;
      const names: Record<string, string> = {};
      for (const [k, v] of Object.entries(row.names ?? {})) {
        if (typeof v === 'string' && v.trim()) names[k] = v.slice(0, 24);
      }
      return { tabCount: count, names };
    } finally {
      db.close();
    }
  } catch {
    return { tabCount: 1, names: {} };
  }
}

export async function saveSenderTabsPrefs(prefs: SenderTabsPrefs): Promise<void> {
  if (!hasIdb()) return;
  try {
    const db = await openDb();
    try {
      await txPut(db, KV_STORE, prefs, 'sender-tabs');
    } finally {
      db.close();
    }
  } catch {
    // local-only convenience — ignore storage failures
  }
}

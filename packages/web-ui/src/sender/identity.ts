/**
 * Device identity for Sender rooms (Sender ТЗ §4): a persistent
 * Ed25519 keypair derived from a 64-byte seed stored in IndexedDB.
 *
 * The seed NEVER leaves the browser — the relay and every other
 * member only ever see the public key (which doubles as the device
 * id, base64url). A lost IndexedDB (cleared storage) regenerates a
 * fresh identity: rooms are ephemeral, no key recovery is needed.
 *
 * v1 stores the seed unencrypted (deliberate, approved): the key
 * authorizes presence in future rooms only; PIN/biometry protection
 * via Argon2id is backlog item #4 (download/sender-backlog.md).
 */
import { Identity, type Handle } from '@me2em/core';
import { randomBytes } from '@me2em/crypto';
import { b64uEncode } from '@t2em/protocol';
import { generateDeviceName } from './names.js';

const DB_NAME = 't2em-sender';
const STORE = 'device';
const KEY = 'main';
const HANDLE_NAME = 't2em-sender';

export interface DeviceIdentity {
  deviceId: string;
  pubkey: string;
  name: string;
  handle: Handle;
}

interface DeviceRecord {
  seed: Uint8Array;
  name: string;
  createdAt: number;
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE)) req.result.createObjectStore(STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB open failed'));
  });
}

function dbGet(db: IDBDatabase): Promise<DeviceRecord | null> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, 'readonly');
    const req = tx.objectStore(STORE).get(KEY);
    req.onsuccess = () => resolve((req.result as DeviceRecord | undefined) ?? null);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB read failed'));
  });
}

function dbPut(db: IDBDatabase, record: DeviceRecord): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).put(record, KEY);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error('IndexedDB write failed'));
  });
}

/** Load (or lazily create) the device identity, then derive the handle. */
export async function loadIdentity(): Promise<DeviceIdentity> {
  const db = await openDb();
  try {
    let record = await dbGet(db);
    if (!record) {
      record = { seed: randomBytes(64), name: generateDeviceName(), createdAt: Date.now() };
      await dbPut(db, record);
    }
    const identity = await Identity.fromSeed(record.seed);
    const handle = await identity.deriveHandle(HANDLE_NAME);
    const pubkey = b64uEncode(handle.getPublicKey());
    return { deviceId: handle.getId(), pubkey, name: record.name, handle };
  } finally {
    db.close();
  }
}

/** Persist a (user-edited) display name. */
export async function saveIdentityName(name: string): Promise<void> {
  const db = await openDb();
  try {
    const record = await dbGet(db);
    if (!record) throw new Error('identity not initialized');
    record.name = name.trim().slice(0, 32) || generateDeviceName();
    await dbPut(db, record);
  } finally {
    db.close();
  }
}

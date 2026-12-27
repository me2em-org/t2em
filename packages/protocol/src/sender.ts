/**
 * Sender — live-clipboard rooms on the Blind Relay (Sender ТЗ, M1).
 *
 * A Sender room is a short-lived group channel between devices. The
 * room code (6 chars, Crockford base32) is PUBLIC routing metadata —
 * the server must know it to deliver messages. Confidentiality never
 * depends on it: content is encrypted with a per-message DEK that is
 * wrapped pairwise for every member via ECDH device handles
 * (@me2em/core `deriveSharedSecret`, X25519+HKDF, UKS-safe). The
 * relay therefore stores ciphertexts and public keys only — the same
 * blind-relay duty as drops (ТЗ §6.3).
 *
 * This module is the single source of truth for the wire shapes and
 * limits shared by `@t2em/relay-server` (Durable Object) and the
 * browser bundle (`@t2em/web-ui` /sender).
 */
import { randomBytes } from '@me2em/crypto';
import { b64uDecodeStrict, isB64uOfLength } from './base64url.js';
import { sha256 } from './hash.js';
import { encodeUtf8 } from './mode-b.js';
import type { Base64Url } from './index.js';

// ---------------------------------------------------------------------------
// Limits (Sender ТЗ §7 — approved 2026-12-23)
// ---------------------------------------------------------------------------

/** Room code length in characters (Crockford base32, ~30 bits). */
export const SENDER_CODE_LENGTH = 6;

/**
 * Crockford base32 alphabet (RFC 4648-inspired, human-safe): the
 * confusable letters I, L, O, U are excluded so a code typed by hand
 * normalizes unambiguously.
 */
export const SENDER_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/** Maximum devices per room (Sender ТЗ §7). */
export const SENDER_MAX_MEMBERS = 8;

/**
 * Maximum tabs per room UI (Sender backlog 2026-12-27). The tab index
 * rides INSIDE the validated envelope as optional routing metadata —
 * the relay sees which tab an entry belongs to (the same trust level
 * as the public room code), never the plaintext.
 */
export const SENDER_MAX_TABS = 5;

/** Maximum retained history entries per room (FIFO, Sender ТЗ §7). */
export const SENDER_MAX_HISTORY = 50;

/** Maximum plaintext size of one paste, bytes (Sender ТЗ §7). */
export const SENDER_MAX_PAYLOAD_BYTES = 100 * 1024;

/**
 * Maximum serialized envelope size the relay accepts, bytes. The
 * payload ciphertext is at most `SENDER_MAX_PAYLOAD_BYTES + 16` (GCM
 * tag); wraps add ~1 KB at the member cap, so this bound is generous
 * but keeps a malformed flood cheap to reject.
 */
export const SENDER_MAX_ENVELOPE_BYTES = 160 * 1024;

/** How many recent history entries get re-wrapped for a late joiner. */
export const SENDER_REWRAP_DEPTH = 20;

/**
 * Room grace period after the last member leaves, ms (Sender ТЗ §7).
 * 24 h: devices left on overnight must not lose the room just because
 * they slept — after the grace the room wipes, and revival moves to the
 * durable registry (signed members bring the same code back).
 */
export const SENDER_GRACE_MS = 24 * 60 * 60 * 1000;

/** Hard room lifetime cap regardless of activity, ms (Sender ТЗ §7): 7 days. */
export const SENDER_MAX_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000;

/**
 * HKDF info string for the pairwise wrap key. FREEZE RULE (§4.5, same
 * discipline as `HKDF_INFO_DROP_V1`): never edit in place — rotate by
 * introducing a new info string and bumping the envelope version.
 */
export const SENDER_WRAP_INFO = 'me2em/t2em/sender/v1/wrap';

/** Context string bound into the Ed25519 `hello` signature. */
export const SENDER_JOIN_CONTEXT = 't2em-sender/v1/join';

/** Maximum device display name length (server-side cap, UTF-16 units). */
export const SENDER_NAME_MAX = 32;

/** Sender protocol version — mirrors the drop envelope versioning. */
export const SENDER_PROTOCOL_VERSION = 1 as const;

// ---------------------------------------------------------------------------
// Room codes
// ---------------------------------------------------------------------------

/**
 * Generate a fresh room code. 32 divides 256, so `byte % 32` over
 * CSPRNG bytes is exactly uniform — no rejection sampling needed.
 */
export function generateRoomCode(): string {
  const bytes = randomBytes(SENDER_CODE_LENGTH);
  let code = '';
  for (const b of bytes) code += SENDER_ALPHABET[b % 32];
  return code;
}

/**
 * Normalize a human-typed code: uppercase, strip separators/spaces and
 * map the Crockford confusables (I, L→1; O→0; U→V). Returns `null`
 * when the result is not a syntactically valid code.
 */
export function normalizeRoomCode(input: string): string | null {
  if (typeof input !== 'string' || input.length > 64) return null;
  const cleaned = input
    .trim()
    .toUpperCase()
    .replace(/[\s\-_.]/g, '')
    .replace(/I/g, '1')
    .replace(/L/g, '1')
    .replace(/O/g, '0')
    .replace(/U/g, 'V');
  return isRoomCode(cleaned) ? cleaned : null;
}

/** Crockford base32 without I, L, O, U. Literal regex — CodeQL recognizes as barrier. */
const ROOM_CODE_RE = /^[0-9A-HJKMNP-TV-Z]{6}$/;

/** True when `code` is exactly `[alphabet]{6}` (already normalized). */
export function isRoomCode(code: string): boolean {
  return ROOM_CODE_RE.test(code);
}

// ---------------------------------------------------------------------------
// Identity / join signing
// ---------------------------------------------------------------------------

/**
 * Canonical byte payload the joining device signs with its Ed25519
 * handle: binds the room code, the device id and the timestamp, so a
 * captured `hello` cannot be replayed into another room.
 */
export function joinMessagePayload(code: string, deviceId: string, ts: number): Uint8Array {
  return encodeUtf8(`${SENDER_JOIN_CONTEXT}|${code}|${deviceId}|${ts}`);
}

// ---------------------------------------------------------------------------
// SAS room fingerprint (optional MITM mitigation — Sender ТЗ §4)
// ---------------------------------------------------------------------------

/**
 * Short authentication string shown in the room header: sha256 over
 * the sorted device ids, rendered as `XXXX-XXXX` (uppercase hex).
 * Members compare it out-of-band to detect a relay that swaps member
 * public keys. Deterministic per membership set.
 */
export async function roomFingerprint(deviceIds: readonly string[]): Promise<string> {
  const canonical = [...deviceIds].sort().join('|');
  const hash = await sha256(encodeUtf8(canonical));
  let hex = '';
  for (let i = 0; i < 4; i++) hex += hash[i].toString(16).padStart(2, '0');
  return hex.toUpperCase().match(/.{4}/g)!.join('-');
}

// ---------------------------------------------------------------------------
// Envelope
// ---------------------------------------------------------------------------

/** One per-recipient DEK wrap: AES-256-GCM over the 32-byte DEK. */
export interface SenderWrap {
  /** Recipient device id (base64url Ed25519 public key). */
  to: Base64Url;
  /** 12-byte IV, base64url. */
  iv: Base64Url;
  /** Wrapped DEK ciphertext (48 bytes: 32 + 16-byte tag), base64url. */
  ct: Base64Url;
}

/**
 * Sender paste envelope — the ONLY thing the relay persists. Payload
 * is encrypted with a fresh per-message DEK (`generateFileKey`);
 * `wraps` carry that DEK to current members under the pairwise wrap
 * key (`hkdfWithInfo(secret, roomCode, SENDER_WRAP_INFO)`) — including
 * a SELF-wrap: the sender must be able to re-read, re-archive and
 * re-wrap their own entries on any device (history replay, revival).
 * A lone sender may legally send zero wraps (solo-room paste).
 */
export interface SenderEnvelope {
  v: typeof SENDER_PROTOCOL_VERSION;
  /** Sender device id (base64url public key, 32 bytes). */
  senderId: Base64Url;
  payload: { iv: Base64Url; ct: Base64Url };
  wraps: SenderWrap[];
  /**
   * Optional UI tab the entry was posted into, 1..SENDER_MAX_TABS.
   * Public routing metadata (relay-visible, like the room code) — it
   * lets even locked entries render in the right tab. Absent = tab 1.
   */
  tab?: number;
}

export class SenderValidationError extends Error {
  constructor(
    public readonly code: 'UNSUPPORTED_VERSION' | 'MALFORMED' | 'INVALID_LENGTH' | 'INVALID_IV' | 'PAYLOAD_TOO_LARGE',
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = 'SenderValidationError';
  }
}

/**
 * Structural validation of a paste envelope, relay-side. The relay
 * checks shape and size caps ONLY — it has no keys and never inspects
 * plaintext (§6.3 blind-relay duty).
 */
export function validateSenderEnvelope(
  value: unknown,
  opts: { maxWraps?: number; maxPayloadBytes?: number } = {},
): SenderEnvelope {
  const maxWraps = opts.maxWraps ?? SENDER_MAX_MEMBERS;
  const maxPayload = opts.maxPayloadBytes ?? SENDER_MAX_PAYLOAD_BYTES;
  if (typeof value !== 'object' || value === null) {
    throw new SenderValidationError('MALFORMED', 'envelope must be an object');
  }
  const v = value as Record<string, unknown>;
  if (v.v !== SENDER_PROTOCOL_VERSION) {
    throw new SenderValidationError('UNSUPPORTED_VERSION', `v must be ${SENDER_PROTOCOL_VERSION}`);
  }
  if (!isB64uOfLength(asString(v.senderId), 32)) {
    throw new SenderValidationError('INVALID_LENGTH', 'senderId must be base64url of 32 bytes');
  }
  const payload = asObject(v.payload, 'payload');
  const iv = asString(payload.iv);
  const ct = asString(payload.ct);
  if (!isB64uOfLength(iv, 12)) {
    throw new SenderValidationError('INVALID_IV', 'payload.iv must be base64url of 12 bytes');
  }
  const ctBytes = b64uDecodeStrict(ct).length;
  if (ctBytes < 16) {
    throw new SenderValidationError('INVALID_LENGTH', 'payload.ct too short (GCM tag)');
  }
  if (ctBytes > maxPayload + 16) {
    throw new SenderValidationError('PAYLOAD_TOO_LARGE', `payload exceeds ${maxPayload} bytes`);
  }
  if (!Array.isArray(v.wraps) || v.wraps.length > maxWraps) {
    throw new SenderValidationError('MALFORMED', `wraps must hold 0..${maxWraps} entries`);
  }
  for (const w of v.wraps) {
    if (typeof w !== 'object' || w === null) {
      throw new SenderValidationError('MALFORMED', 'wrap must be an object');
    }
    const wrap = w as Record<string, unknown>;
    if (!isB64uOfLength(asString(wrap.to), 32)) {
      throw new SenderValidationError('INVALID_LENGTH', 'wrap.to must be base64url of 32 bytes');
    }
    if (!isB64uOfLength(asString(wrap.iv), 12)) {
      throw new SenderValidationError('INVALID_IV', 'wrap.iv must be base64url of 12 bytes');
    }
    if (b64uDecodeStrict(asString(wrap.ct)).length !== 48) {
      throw new SenderValidationError('INVALID_LENGTH', 'wrap.ct must wrap a 32-byte DEK (48 bytes)');
    }
  }
  if (v.tab !== undefined) {
    const tab = v.tab;
    if (typeof tab !== 'number' || !Number.isInteger(tab) || tab < 1 || tab > SENDER_MAX_TABS) {
      throw new SenderValidationError('MALFORMED', `tab must be an integer 1..${SENDER_MAX_TABS}`);
    }
  }
  return value as unknown as SenderEnvelope;
}

function asString(value: unknown): string {
  if (typeof value !== 'string') throw new SenderValidationError('MALFORMED', 'expected string field');
  return value;
}

function asObject(value: unknown, field: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null) {
    throw new SenderValidationError('MALFORMED', `${field} must be an object`);
  }
  return value as Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Wire protocol (client ⇄ Durable Object, JSON over WebSocket)
// ---------------------------------------------------------------------------

/** A room participant as seen by everyone. */
export interface SenderMember {
  deviceId: Base64Url;
  pubkey: Base64Url;
  name: string;
}

/** A history entry as stored and replayed by the relay (ciphertext only). */
export interface SenderHistoryItem {
  seq: number;
  senderId: Base64Url;
  ts: number;
  envelope: SenderEnvelope;
}

export type SenderErrorCode =
  | 'ROOM_NOT_FOUND'
  | 'ROOM_FULL'
  | 'ROOM_EXPIRED'
  | 'BAD_SIG'
  | 'MALFORMED'
  | 'PAYLOAD_TOO_LARGE'
  | 'INTERNAL';

/** Client → DO messages. */
export type SenderClientMessage =
  | {
      type: 'hello';
      deviceId: Base64Url;
      pubkey: Base64Url;
      name: string;
      ts: number;
      sig: Base64Url;
      /** Last seq the client already holds (reconnect catch-up hint). */
      after?: number;
    }
  | { type: 'paste'; envelope: SenderEnvelope }
  | { type: 'rewrap'; seq: number; to: Base64Url; iv: Base64Url; ct: Base64Url }
  | {
      /** Ask present members to re-wrap specific locked seqs for me
       *  (late-joiner catch-up that missed the arrival burst). */
      type: 'rewrap_req';
      seqs: number[];
    }
  | {
      /** Update THIS device's display name (relay stamps deviceId from
       *  the socket attachment and broadcasts member_updated). */
      type: 'rename';
      name: string;
    }
  | {
      /** Application-level liveness probe (browsers cannot send WS
       *  protocol pings). The DO answers `pong`; the client's watchdog
       *  reconnects when frames stop arriving (dead mobile sockets
       *  never fire `close`, which silently dropped broadcasts). */
      type: 'ping';
    };

/** DO → client messages. */
export type SenderServerMessage =
  | {
      type: 'welcome';
      you: Base64Url;
      members: SenderMember[];
      sas: string;
      /** Epoch ms when the room stops accepting joins. */
      expiresAt: number;
      lastSeq: number;
    }
  | { type: 'history'; items: SenderHistoryItem[] }
  | { type: 'member_joined'; member: SenderMember }
  | { type: 'member_left'; deviceId: Base64Url }
  | { type: 'paste'; seq: number; envelope: SenderEnvelope }
  | {
      type: 'rewrap';
      seq: number;
      /** Device that re-wrapped the DEK — the recipient derives the
       *  pairwise key against THIS peer, not the original sender. */
      from: Base64Url;
      iv: Base64Url;
      ct: Base64Url;
    }
  | {
      type: 'rewrap_req';
      /** Requester device id — stamped by the relay from the socket
       *  attachment, never trusted from the wire. */
      from: Base64Url;
      seqs: number[];
    }
  | {
      type: 'member_updated';
      /** Device whose name changed — stamped by the relay. */
      deviceId: Base64Url;
      name: string;
    }
  | {
      /** Reply to the client liveness probe (`ping`). */
      type: 'pong';
      ts: number;
    }
  | { type: 'error'; code: SenderErrorCode; message?: string };

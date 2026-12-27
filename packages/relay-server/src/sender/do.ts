/**
 * SenderRoom — Durable Object with WebSocket hibernation (Sender ТЗ
 * §5). One instance per room code (`idFromName(code)`); SQLite-backed
 * (free-plan DOs are SQLite-only).
 *
 * Blind-relay duty (§6.3, unchanged): the DO persists ciphertext
 * envelopes, public keys and presence — it holds no keys and never
 * sees plaintext. Everything crypto happens in the clients.
 *
 * Runtime shape:
 *   - WebSocket hibernation: idle sockets cost no duration; incoming
 *     frames wake the DO (billed 20:1 as requests on the free plan).
 *     `ping`/`pong` is answered inside the runtime via
 *     `setWebSocketAutoResponse` and never wakes the object.
 *   - `alarm()` owns expiry: 24 h grace after the last member leaves,
 *     7-day hard lifetime cap — either triggers a full wipe. The wipe
 *     first freezes the code in the durable registry (SENDER_REGISTRY,
 *     ./registry-do.js): a signature-verified member can revive the
 *     same code afterwards (stage-2 room persistence).
 *   - `fetch()` serves the WS upgrade (GET, routed by the worker) and
 *     `POST /create` (worker→DO loopback for /sender/api/create).
 */
import {
  SENDER_GRACE_MS,
  SENDER_MAX_ENVELOPE_BYTES,
  SENDER_MAX_LIFETIME_MS,
  SENDER_MAX_MEMBERS,
  SenderValidationError,
  b64uDecodeStrict,
  isB64uOfLength,
  isRoomCode,
  joinMessagePayload,
  validateSenderEnvelope,
  type SenderClientMessage,
  type SenderEnvelope,
  type SenderErrorCode,
  type SenderHistoryItem,
  type SenderMember,
  type SenderServerMessage,
} from '@t2em/protocol';
import { verifyRaw } from '@me2em/crypto';
import { sanitizeName, SenderRoomCore, type SenderMemberRecord } from './room-core.js';

/** WebSocket close codes reserved for the sender protocol. */
const CLOSE_EXPIRED = 4000;
const CLOSE_REPLACED = 4001;

/** Hibernation API: hard cap on simultaneously accepted sockets. */
const MAX_SOCKETS = 16;

/** Largest accepted client frame, in UTF-16 code units (≈ envelope cap). */
const MAX_FRAME_CHARS = SENDER_MAX_ENVELOPE_BYTES + 32 * 1024;

type SocketAttachment = { deviceId?: string } | null;

export class SenderRoomDO {
  #state: DurableObjectState;
  #env: Record<string, unknown>;
  #core: SenderRoomCore;
  #code = '';
  #ready: Promise<void> | null = null;

  constructor(state: DurableObjectState, env: Record<string, unknown>) {
    this.#state = state;
    this.#env = env;
    // ping/pong never wakes the object (Sender ТЗ §5 hibernation duty).
    this.#state.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
    this.#core = new SenderRoomCore();
  }

  /** Registry namespace binding (absent in bare tests/dev runtimes). */
  #registry(): DurableObjectNamespace | null {
    const ns = this.#env.SENDER_REGISTRY;
    return ns && typeof (ns as DurableObjectNamespace).idFromName === 'function'
      ? (ns as DurableObjectNamespace)
      : null;
  }

  /**
   * Internal registry loopback call (one DO instance per room code).
   * Returns null when the binding is absent or the call failed — the
   * room must never break because of the registry; a null/deny on the
   * revival path fails closed (ROOM_NOT_FOUND).
   */
  async #registryCall(op: string, body: Record<string, unknown>): Promise<{ ok: boolean; lastSeq?: number } | null> {
    const ns = this.#registry();
    if (!ns || !this.#code) return null;
    try {
      const res = await ns.get(ns.idFromName(this.#code)).fetch(
        new Request(`https://registry.internal/${op}?room=${this.#code}`, {
          method: 'POST',
          body: JSON.stringify(body),
          headers: { 'content-type': 'application/json' },
        }),
      );
      if (!res.ok) return { ok: false };
      return (await res.json()) as { ok: boolean; lastSeq?: number };
    } catch {
      return null;
    }
  }

  // -- lifecycle --------------------------------------------------------------

  /** Lazy one-shot state load (DO wakes cold after hibernation). */
  #ensureInit(): Promise<void> {
    if (!this.#ready) {
      this.#ready = this.#init().catch((err) => {
        this.#ready = null;
        throw err;
      });
    }
    return this.#ready;
  }

  async #init(): Promise<void> {
    const sql = this.#state.storage.sql;
    sql.exec(
      `CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
       CREATE TABLE IF NOT EXISTS members (deviceId TEXT PRIMARY KEY, pubkey TEXT NOT NULL, name TEXT NOT NULL, joinedAt INTEGER NOT NULL);
       CREATE TABLE IF NOT EXISTS history (seq INTEGER PRIMARY KEY, senderId TEXT NOT NULL, ts INTEGER NOT NULL, envelope TEXT NOT NULL);`,
    );
    for (const row of sql.exec<{ k: string; v: string }>(`SELECT k, v FROM meta`)) {
      if (row.k === 'createdAt' && this.#core.createdAt === null) this.#core.createdAt = Number(row.v);
      if (row.k === 'lastLeaveAt' && this.#core.lastLeaveAt === null) this.#core.lastLeaveAt = Number(row.v);
      if (row.k === 'lastSeq' && this.#core.lastSeq === 0) this.#core.lastSeq = Number(row.v);
    }
    for (const row of sql.exec<{ deviceId: string; pubkey: string; name: string; joinedAt: number }>(
      `SELECT deviceId, pubkey, name, joinedAt FROM members`,
    )) {
      this.#core.members.set(row.deviceId, {
        deviceId: row.deviceId,
        pubkey: row.pubkey,
        name: row.name,
        joinedAt: row.joinedAt,
      });
    }
    for (const row of sql.exec<{ seq: number; senderId: string; ts: number; envelope: string }>(
      `SELECT seq, senderId, ts, envelope FROM history ORDER BY seq`,
    )) {
      try {
        this.#core.history.push({
          seq: row.seq,
          senderId: row.senderId,
          ts: row.ts,
          envelope: JSON.parse(row.envelope) as SenderEnvelope,
        });
      } catch {
        // A corrupt persisted row (should never happen) must not brick
        // the room — drop the row from memory, keep the rest.
      }
    }
  }

  // -- HTTP surface -----------------------------------------------------------

  async fetch(request: Request): Promise<Response> {
    await this.#ensureInit();
    const url = new URL(request.url);
    const roomParam = url.searchParams.get('room') ?? '';
    if (!isRoomCode(roomParam)) {
      return Response.json({ error: { code: 'MALFORMED', message: 'invalid room code' } }, { status: 400 });
    }
    this.#code = roomParam;

    // Worker → DO loopback: allocate the room (idempotent).
    if (url.pathname === '/create') {
      if (!this.#core.exists()) {
        this.#core.create();
        this.#persistMeta();
        await this.#registryCall('init', {}); // durable code allocation
      }
      return Response.json({ created: true });
    }

    // WebSocket upgrade — everything else is refused.
    if ((request.headers.get('Upgrade') ?? '').toLowerCase() !== 'websocket') {
      return Response.json({ error: { code: 'MALFORMED', message: 'websocket upgrade required' } }, { status: 426 });
    }
    if (this.#core.exists() && this.#core.expiry() !== 'none') {
      // Decayed but not yet wiped: the alarm is imminent; after the
      // wipe the upgrade succeeds again and hello can revive the room.
      return Response.json({ error: { code: 'ROOM_EXPIRED', message: 'room expired' } }, { status: 410 });
    }
    // A wiped or never-created room still upgrades: hello decides —
    // registry revival for a known member, ROOM_NOT_FOUND otherwise
    // (this also kills the raw "ws connection failed" console noise).
    if (this.#state.getWebSockets().length >= MAX_SOCKETS) {
      return Response.json({ error: { code: 'ROOM_FULL', message: 'too many connections' } }, { status: 429 });
    }

    const pair = new WebSocketPair();
    this.#state.acceptWebSocket(pair[1]);
    return new Response(null, { status: 101, webSocket: pair[0] });
  }

  // -- hibernation handlers ------------------------------------------------------

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    try {
      await this.#ensureInit();
      if (typeof message !== 'string') {
        this.#fail(ws, 'MALFORMED', 'text frames only');
        return;
      }
      if (message.length > MAX_FRAME_CHARS) {
        this.#fail(ws, 'MALFORMED', 'frame too large');
        return;
      }
      let msg: SenderClientMessage;
      try {
        msg = JSON.parse(message) as SenderClientMessage;
      } catch {
        this.#fail(ws, 'MALFORMED', 'invalid JSON');
        return;
      }
      if (typeof msg !== 'object' || msg === null || typeof msg.type !== 'string') {
        this.#fail(ws, 'MALFORMED', 'missing message type');
        return;
      }
      const att = (ws.deserializeAttachment() ?? {}) as SocketAttachment;
      switch (msg.type) {
        case 'hello':
          await this.#hello(ws, msg);
          break;
        case 'paste':
          await this.#paste(ws, att, msg);
          break;
        case 'rewrap':
          await this.#rewrap(att, msg);
          break;
        case 'rewrap_req':
          this.#rewrapReq(ws, att, msg);
          break;
        case 'rename':
          this.#rename(ws, att, msg);
          break;
        case 'ping':
          // Liveness probe: answer without touching room state. Wakes
          // the DO from hibernation (~20:1 billed like a request — the
          // 45 s client interval is the deliberate trade-off for
          // detecting dead sockets that never fire `close`).
          ws.send(JSON.stringify({ type: 'pong', ts: this.#core.now() } satisfies SenderServerMessage));
          break;
        default:
          this.#fail(ws, 'MALFORMED', 'unknown message type');
      }
    } catch (err) {
      // A handler bug must never take the room down — report and keep
      // the socket; the runtime would otherwise close it.
      console.error('sender: message handler failed', (err as Error).name);
      this.#fail(ws, 'INTERNAL', 'internal error');
    }
  }

  async webSocketClose(ws: WebSocket, _code: number, _reason: string, _wasClean: boolean): Promise<void> {
    try {
      await this.#ensureInit();
    } catch {
      return;
    }
    const att = (ws.deserializeAttachment() ?? {}) as SocketAttachment;
    if (!att?.deviceId || !this.#core.exists()) return;
    if (!this.#core.leave(att.deviceId)) return;
    const sql = this.#state.storage.sql;
    sql.exec(`DELETE FROM members WHERE deviceId = ?`, att.deviceId);
    this.#broadcastExcept(null, { type: 'member_left', deviceId: att.deviceId });
    if (this.#core.members.size === 0) {
      this.#persistMeta();
      await this.#state.storage.setAlarm(this.#core.now() + SENDER_GRACE_MS);
    }
  }

  async webSocketError(_ws: WebSocket, _err: unknown): Promise<void> {
    // The runtime closes the socket afterwards; webSocketClose cleans up.
  }

  // -- alarm: TTL ownership ------------------------------------------------------

  async alarm(): Promise<void> {
    try {
      await this.#ensureInit();
    } catch {
      return;
    }
    const expiry = this.#core.expiry();
    if (expiry === 'none') {
      // Defensive re-arm (a revived room must not rely on the join
      // path having cleared the alarm).
      if (this.#core.members.size === 0 && this.#core.lastLeaveAt !== null) {
        const hard = (this.#core.createdAt ?? 0) + SENDER_MAX_LIFETIME_MS;
        const grace = this.#core.lastLeaveAt + SENDER_GRACE_MS;
        await this.#state.storage.setAlarm(Math.min(hard, grace));
      } else {
        await this.#state.storage.deleteAlarm();
      }
      return;
    }
    // Freeze the code in the durable registry BEFORE wiping: members
    // keep the right to revive this same code (seq continues).
    await this.#registryCall('death', { lastSeq: this.#core.lastSeq });
    // Wipe everything; sockets learn via close code 4000.
    this.#core.wipe();
    const sql = this.#state.storage.sql;
    sql.exec(`DELETE FROM meta; DELETE FROM members; DELETE FROM history;`);
    for (const ws of this.#state.getWebSockets()) {
      try {
        ws.close(CLOSE_EXPIRED, 'ROOM_EXPIRED');
      } catch {
        // already closing
      }
    }
    await this.#state.storage.deleteAlarm();
  }

  // -- message handlers -----------------------------------------------------------

  async #hello(ws: WebSocket, msg: Extract<SenderClientMessage, { type: 'hello' }>): Promise<void> {
    const deviceId = msg.deviceId;
    const pubkey = msg.pubkey;
    // deviceId IS the base64url public key — enforce equality so a
    // mismatched pair cannot poison the pairwise key derivation.
    if (!isB64uOfLength(deviceId, 32) || deviceId !== pubkey) {
      this.#fail(ws, 'MALFORMED', 'deviceId must be base64url of its 32-byte public key');
      return;
    }
    const ts = msg.ts;
    if (typeof ts !== 'number' || !Number.isInteger(ts)) {
      this.#fail(ws, 'MALFORMED', 'ts must be an integer');
      return;
    }
    let sigOk: boolean;
    try {
      sigOk = verifyRaw(
        b64uDecodeStrict(pubkey),
        joinMessagePayload(this.#code, deviceId, ts),
        b64uDecodeStrict(msg.sig),
      );
    } catch {
      sigOk = false;
    }
    if (!sigOk) {
      this.#fail(ws, 'BAD_SIG', 'hello signature rejected');
      return;
    }
    if (!this.#core.exists()) {
      // Revival path (stage 2): the room was wiped. The durable
      // registry decides whether this device may bring the code back —
      // only a device that joined the previous incarnation (the hello
      // signature above was verified before this call).
      const reg = await this.#registryCall('revive', { deviceId });
      if (!reg?.ok || typeof reg.lastSeq !== 'number') {
        this.#fail(ws, 'ROOM_NOT_FOUND', 'unknown room');
        return;
      }
      this.#core.revive(reg.lastSeq);
      this.#persistMeta();
    }
    if (this.#core.expiry() !== 'none') {
      this.#fail(ws, 'ROOM_EXPIRED', 'room expired');
      return;
    }

    const record: SenderMemberRecord = {
      deviceId,
      pubkey,
      name: sanitizeName(msg.name),
      joinedAt: this.#core.now(),
    };
    const joined = this.#core.join(record);
    if (!joined.ok) {
      this.#fail(ws, joined.code, joined.code === 'ROOM_FULL' ? 'room is full' : 'room expired');
      return;
    }

    // Same device, second tab: evict the previous socket.
    if (joined.replaced) {
      for (const other of this.#state.getWebSockets()) {
        if (other === ws) continue;
        const otherAtt = (other.deserializeAttachment() ?? {}) as SocketAttachment;
        if (otherAtt?.deviceId === deviceId) {
          try {
            other.close(CLOSE_REPLACED, 'REPLACED');
          } catch {
            // already closing
          }
        }
      }
    }

    ws.serializeAttachment({ deviceId });
    const sql = this.#state.storage.sql;
    sql.exec(
      `INSERT INTO members (deviceId, pubkey, name, joinedAt) VALUES (?, ?, ?, ?)
       ON CONFLICT(deviceId) DO UPDATE SET pubkey = excluded.pubkey, name = excluded.name, joinedAt = excluded.joinedAt`,
      deviceId,
      pubkey,
      record.name,
      record.joinedAt,
    );
    this.#persistMeta();
    if (this.#state.storage.getAlarm() !== null) await this.#state.storage.deleteAlarm(); // join revived the room
    await this.#registryCall('member', { deviceId }); // durable membership (revival entitlement)

    const members: SenderMember[] = [...this.#core.members.values()].map(({ deviceId: d, pubkey: p, name: n }) => ({
      deviceId: d,
      pubkey: p,
      name: n,
    }));
    const welcome: SenderServerMessage = {
      type: 'welcome',
      you: deviceId,
      members,
      sas: await this.#core.fingerprint(),
      expiresAt: (this.#core.createdAt ?? this.#core.now()) + SENDER_MAX_LIFETIME_MS,
      lastSeq: this.#core.lastSeq,
    };
    ws.send(JSON.stringify(welcome));
    const items: SenderHistoryItem[] = this.#core.historyAfter(msg.after).map((h) => ({
      seq: h.seq,
      senderId: h.senderId,
      ts: h.ts,
      envelope: h.envelope,
    }));
    if (items.length > 0) ws.send(JSON.stringify({ type: 'history', items } satisfies SenderServerMessage));
    this.#broadcastExcept(ws, { type: 'member_joined', member: members.find((m) => m.deviceId === deviceId)! });
  }

  async #paste(
    ws: WebSocket,
    att: SocketAttachment,
    msg: Extract<SenderClientMessage, { type: 'paste' }>,
  ): Promise<void> {
    if (!att?.deviceId) {
      this.#fail(ws, 'MALFORMED', 'hello first');
      return;
    }
    if (this.#core.expiry() !== 'none') {
      this.#fail(ws, 'ROOM_EXPIRED', 'room expired');
      return;
    }
    let envelope: SenderEnvelope;
    try {
      envelope = validateSenderEnvelope(msg.envelope, { maxWraps: SENDER_MAX_MEMBERS });
    } catch (err) {
      if (err instanceof SenderValidationError) this.#fail(ws, err.code as SenderErrorCode, 'envelope rejected');
      else this.#fail(ws, 'MALFORMED', 'envelope rejected');
      return;
    }
    if (envelope.senderId !== att.deviceId) {
      this.#fail(ws, 'MALFORMED', 'senderId mismatch');
      return;
    }
    const seq = this.#core.addPaste(envelope);
    const record = this.#core.history[this.#core.history.length - 1];
    this.#state.storage.sql.exec(
      `INSERT INTO history (seq, senderId, ts, envelope) VALUES (?, ?, ?, ?)`,
      seq,
      record.senderId,
      record.ts,
      JSON.stringify(envelope),
    );
    this.#persistMeta();
    this.#broadcastExcept(null, { type: 'paste', seq, envelope });
  }

  async #rewrap(att: SocketAttachment, msg: Extract<SenderClientMessage, { type: 'rewrap' }>): Promise<void> {
    if (!att?.deviceId) return; // silent: nothing to protect here
    const { seq, to, iv, ct } = msg;
    if (
      typeof seq !== 'number' ||
      !Number.isInteger(seq) ||
      seq < 0 ||
      seq > this.#core.lastSeq ||
      !isB64uOfLength(to, 32) ||
      !isB64uOfLength(iv, 12) ||
      b64uDecodeStrict(ct).length > 64
    ) {
      // Malformed rewrap: drop silently — the sender retries via its
      // own rewrap scan; no error channel needed.
      return;
    }
    const target = this.#findByDevice(to);
    if (target) {
      const out: SenderServerMessage = { type: 'rewrap', seq, from: att.deviceId, iv, ct };
      target.send(JSON.stringify(out));
    }
  }

  /**
   * Late-catch-up request: broadcast the locked seqs to every OTHER
   * member; those holding plaintext + envelope answer with `rewrap`
   * frames. Envelope-shaped only — no plaintext ever touches the DO.
   */
  #rewrapReq(
    ws: WebSocket,
    att: SocketAttachment,
    msg: Extract<SenderClientMessage, { type: 'rewrap_req' }>,
  ): void {
    if (!att?.deviceId) return; // silent: nothing to protect here
    if (!Array.isArray(msg.seqs)) return;
    const seqs = [...new Set(msg.seqs)]
      .filter((s) => typeof s === 'number' && Number.isInteger(s) && s >= 0 && s <= this.#core.lastSeq)
      .slice(0, 50);
    if (seqs.length === 0) return;
    this.#broadcastExcept(ws, { type: 'rewrap_req', from: att.deviceId, seqs });
  }

  /**
   * Display-name update: the relay trusts only the socket-attached
   * identity, sanitizes, persists and rebroadcasts — every member's
   * member chip refreshes without a reconnect (hello still carries the
   * fresh name for cold rooms and revival).
   */
  #rename(
    ws: WebSocket,
    att: SocketAttachment,
    msg: Extract<SenderClientMessage, { type: 'rename' }>,
  ): void {
    if (!att?.deviceId || !this.#core.members.has(att.deviceId)) {
      this.#fail(ws, 'MALFORMED', 'hello first');
      return;
    }
    const name = sanitizeName(msg.name);
    const member = this.#core.members.get(att.deviceId)!;
    member.name = name;
    this.#state.storage.sql.exec(`UPDATE members SET name = ? WHERE deviceId = ?`, name, att.deviceId);
    this.#broadcastExcept(null, { type: 'member_updated', deviceId: att.deviceId, name });
  }

  // -- helpers ---------------------------------------------------------------

  #findByDevice(deviceId: string): WebSocket | null {
    for (const ws of this.#state.getWebSockets()) {
      const att = (ws.deserializeAttachment() ?? {}) as SocketAttachment;
      if (att?.deviceId === deviceId) return ws;
    }
    return null;
  }

  #broadcastExcept(exclude: WebSocket | null, msg: SenderServerMessage): void {
    const data = JSON.stringify(msg);
    for (const ws of this.#state.getWebSockets()) {
      if (ws === exclude) continue;
      try {
        ws.send(data);
      } catch {
        // closing socket — webSocketClose will clean up
      }
    }
  }

  #fail(ws: WebSocket, code: SenderErrorCode, message: string): void {
    const out: SenderServerMessage = { type: 'error', code, message };
    try {
      ws.send(JSON.stringify(out));
    } catch {
      // socket already gone
    }
  }

  #persistMeta(): void {
    const core = this.#core;
    const sql = this.#state.storage.sql;
    if (core.createdAt === null) return;
    sql.exec(
      `INSERT INTO meta (k, v) VALUES ('createdAt', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`,
      String(core.createdAt),
    );
    sql.exec(
      `INSERT INTO meta (k, v) VALUES ('lastLeaveAt', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`,
      core.lastLeaveAt === null ? '' : String(core.lastLeaveAt),
    );
    sql.exec(
      `INSERT INTO meta (k, v) VALUES ('lastSeq', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`,
      String(core.lastSeq),
    );
  }
}

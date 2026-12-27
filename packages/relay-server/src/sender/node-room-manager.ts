/**
 * In-memory Sender room manager for self-hosted Node.js deployments.
 * 
 * This implements the sender backend using in-memory state and WebSocket
 * connections via the `ws` package. For production, consider using a
 * persistent storage solution or the Durable Object-based backend (worker.ts).
 */
import type { Server } from 'http';
import { WebSocketServer, type WebSocket } from 'ws';
import { SenderRegistryCore } from './registry-core.js';
import { SenderRoomCore, sanitizeName, type SenderMemberRecord } from './room-core.js';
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

/** WebSocket close codes reserved for the sender protocol. */
const CLOSE_EXPIRED = 4000;
const CLOSE_REPLACED = 4001;

/** Hibernation API: hard cap on simultaneously accepted sockets. */
const MAX_SOCKETS = 16;

/** Largest accepted client frame, in UTF-16 code units (≈ envelope cap). */
const MAX_FRAME_CHARS = SENDER_MAX_ENVELOPE_BYTES + 32 * 1024;

type SocketAttachment = { deviceId?: string } | null;

interface RoomState {
  code: string;
  core: SenderRoomCore;
  sockets: Set<WebSocket>;
  graceTimer?: NodeJS.Timeout;
}

interface SocketWithAttachment extends WebSocket {
  _attachment?: SocketAttachment;
}

export class InMemorySenderRoomManager {
  private readonly rooms = new Map<string, RoomState>();
  /** Durable registry mirror (stage-2 revival), keyed by room code. */
  private readonly registry = new Map<string, SenderRegistryCore>();
  private wss: WebSocketServer | null = null;

  #registryFor(code: string): SenderRegistryCore | null {
    if (!isRoomCode(code)) return null;
    let core = this.registry.get(code);
    if (!core) {
      core = new SenderRegistryCore();
      this.registry.set(code, core);
    }
    return core;
  }

  /** Initialize the WebSocket server. */
  init(server: Server): void {
    this.wss = new WebSocketServer({ noServer: true });

    server.on('upgrade', (req, socket, head) => {
      const url = new URL(req.url ?? '', `http://${req.headers.host}`);
      
      if (url.pathname !== '/sender/ws') {
        socket.destroy();
        return;
      }

      const code = url.searchParams.get('room');
      if (!code || !isRoomCode(code)) {
        socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
        socket.destroy();
        return;
      }

      this.wss!.handleUpgrade(req, socket, head, (ws) => {
        this.handleConnection(ws, code);
      });
    });
  }

  /** Handle a new WebSocket connection. */
  private handleConnection(ws: WebSocket, code: string): void {
    let room = this.rooms.get(code);

    if (!room) {
      // No live state (wiped or unknown): the upgrade succeeds and
      // hello decides — registry revival or ROOM_NOT_FOUND.
      const core = new SenderRoomCore();
      room = { code, core, sockets: new Set() };
      this.rooms.set(code, room);
    }

    const { core, sockets } = room;

    // Decayed but not yet wiped: the grace timer is about to fire.
    if (core.exists() && core.expiry() !== 'none') {
      ws.close(CLOSE_EXPIRED, 'ROOM_EXPIRED');
      return;
    }

    if (sockets.size >= MAX_SOCKETS) {
      ws.close(1013, 'ROOM_FULL');
      return;
    }

    sockets.add(ws);

    // Send welcome message after hello
    ws.on('message', async (data) => {
      await this.handleMessage(ws, room!, data.toString());
    });

    ws.on('close', () => {
      sockets.delete(ws);
      const att = (ws as SocketWithAttachment)._attachment;
      
      if (att?.deviceId && core.exists()) {
        if (core.leave(att.deviceId)) {
          this.broadcast(room!, { type: 'member_left', deviceId: att.deviceId });
          
          // Start grace timer if room is empty
          if (core.members.size === 0) {
            this.scheduleGraceTimeout(code, room!);
          }
        }
      }
    });

    ws.on('error', () => {
      sockets.delete(ws);
    });
  }

  /** Handle incoming WebSocket message. */
  private async handleMessage(ws: WebSocket, room: RoomState, data: string): Promise<void> {
    try {
      if (data.length > MAX_FRAME_CHARS) {
        this.fail(ws, 'MALFORMED', 'frame too large');
        return;
      }

      let msg: SenderClientMessage;
      try {
        msg = JSON.parse(data) as SenderClientMessage;
      } catch {
        this.fail(ws, 'MALFORMED', 'invalid JSON');
        return;
      }

      if (typeof msg !== 'object' || msg === null || typeof msg.type !== 'string') {
        this.fail(ws, 'MALFORMED', 'missing message type');
        return;
      }

      const att = (ws as SocketWithAttachment)._attachment ?? null;

      switch (msg.type) {
        case 'hello':
          await this.handleHello(ws, room, msg);
          break;
        case 'paste':
          await this.handlePaste(ws, room, att, msg);
          break;
        case 'rewrap':
          this.handleRewrap(room, att, msg);
          break;
        case 'rewrap_req':
          this.handleRewrapReq(room, ws, att, msg);
          break;
        case 'rename':
          this.handleRename(ws, room, att, msg);
          break;
        case 'ping':
          ws.send(JSON.stringify({ type: 'pong', ts: room.core.now() } satisfies SenderServerMessage));
          break;
        default:
          this.fail(ws, 'MALFORMED', 'unknown message type');
      }
    } catch (err) {
      console.error('sender: message handler failed', (err as Error).name);
      this.fail(ws, 'INTERNAL', 'internal error');
    }
  }

  /** Handle hello message (join room). */
  private async handleHello(
    ws: WebSocket,
    room: RoomState,
    msg: Extract<SenderClientMessage, { type: 'hello' }>
  ): Promise<void> {
    const { core, sockets } = room;
    const deviceId = msg.deviceId;
    const pubkey = msg.pubkey;

    if (!isB64uOfLength(deviceId, 32) || deviceId !== pubkey) {
      this.fail(ws, 'MALFORMED', 'deviceId must be base64url of its 32-byte public key');
      return;
    }

    const ts = msg.ts;
    if (typeof ts !== 'number' || !Number.isInteger(ts)) {
      this.fail(ws, 'MALFORMED', 'ts must be an integer');
      return;
    }

    let sigOk: boolean;
    try {
      sigOk = verifyRaw(
        b64uDecodeStrict(pubkey),
        joinMessagePayload(room.code, deviceId, ts),
        b64uDecodeStrict(msg.sig),
      );
    } catch {
      sigOk = false;
    }

    if (!sigOk) {
      this.fail(ws, 'BAD_SIG', 'hello signature rejected');
      return;
    }

    if (!core.exists()) {
      // Revival path (stage 2): only a device that joined the previous
      // incarnation (hello signature verified above) may revive it.
      const reg = this.#registryFor(room.code)?.revive(deviceId);
      if (!reg?.ok) {
        this.fail(ws, 'ROOM_NOT_FOUND', 'unknown room');
        this.rooms.delete(room.code); // don't leak empty cores for garbage codes
        return;
      }
      core.revive(reg.lastSeq);
    }

    const record: SenderMemberRecord = {
      deviceId,
      pubkey,
      name: sanitizeName(msg.name),
      joinedAt: core.now(),
    };

    const joined = core.join(record);
    if (!joined.ok) {
      this.fail(ws, joined.code, joined.code === 'ROOM_FULL' ? 'room is full' : 'room expired');
      return;
    }

    // Same device, second tab: evict the previous socket.
    if (joined.replaced) {
      for (const other of sockets) {
        if (other === ws) continue;
        const otherAtt = (other as SocketWithAttachment)._attachment;
        if (otherAtt?.deviceId === deviceId) {
          try {
            other.close(CLOSE_REPLACED, 'REPLACED');
          } catch {
            // already closing
          }
        }
      }
    }

    (ws as SocketWithAttachment)._attachment = { deviceId };

    // Cancel grace timer if room was empty
    if (room.graceTimer) {
      clearTimeout(room.graceTimer);
      room.graceTimer = undefined;
    }

    // Durable membership (revival entitlement), mirrors the DO backend.
    this.#registryFor(room.code)?.addMember(deviceId);

    const members: SenderMember[] = [...core.members.values()].map(({ deviceId: d, pubkey: p, name: n }) => ({
      deviceId: d,
      pubkey: p,
      name: n,
    }));

    const welcome: SenderServerMessage = {
      type: 'welcome',
      you: deviceId,
      members,
      sas: await core.fingerprint(),
      expiresAt: (core.createdAt ?? core.now()) + SENDER_MAX_LIFETIME_MS,
      lastSeq: core.lastSeq,
    };

    ws.send(JSON.stringify(welcome));

    const items: SenderHistoryItem[] = core.historyAfter(msg.after).map((h) => ({
      seq: h.seq,
      senderId: h.senderId,
      ts: h.ts,
      envelope: h.envelope,
    }));

    if (items.length > 0) {
      ws.send(JSON.stringify({ type: 'history', items } satisfies SenderServerMessage));
    }

    this.broadcast(room, { type: 'member_joined', member: members.find((m) => m.deviceId === deviceId)! });
  }

  /** Handle paste message. */
  private async handlePaste(
    ws: WebSocket,
    room: RoomState,
    att: SocketAttachment,
    msg: Extract<SenderClientMessage, { type: 'paste' }>
  ): Promise<void> {
    const { core } = room;

    if (!att?.deviceId) {
      this.fail(ws, 'MALFORMED', 'hello first');
      return;
    }

    if (core.expiry() !== 'none') {
      this.fail(ws, 'ROOM_EXPIRED', 'room expired');
      return;
    }

    let envelope: SenderEnvelope;
    try {
      envelope = validateSenderEnvelope(msg.envelope, { maxWraps: SENDER_MAX_MEMBERS });
    } catch (err) {
      if (err instanceof SenderValidationError) this.fail(ws, err.code as SenderErrorCode, 'envelope rejected');
      else this.fail(ws, 'MALFORMED', 'envelope rejected');
      return;
    }

    if (envelope.senderId !== att.deviceId) {
      this.fail(ws, 'MALFORMED', 'senderId mismatch');
      return;
    }

    const seq = core.addPaste(envelope);

    this.broadcast(room, { type: 'paste', seq, envelope });
  }

  /** Handle rename: sanitize, persist to the in-memory core, rebroadcast. */
  private handleRename(
    ws: WebSocket,
    room: RoomState,
    att: SocketAttachment,
    msg: Extract<SenderClientMessage, { type: 'rename' }>
  ): void {
    if (!att?.deviceId || !room.core.members.has(att.deviceId)) {
      this.fail(ws, 'MALFORMED', 'hello first');
      return;
    }
    const name = sanitizeName(msg.name);
    room.core.members.get(att.deviceId)!.name = name;
    this.broadcast(room, { type: 'member_updated', deviceId: att.deviceId, name });
  }

  /** Handle rewrap message. */
  private handleRewrap(
    room: RoomState,
    att: SocketAttachment,
    msg: Extract<SenderClientMessage, { type: 'rewrap' }>
  ): void {
    if (!att?.deviceId) return; // silent: nothing to protect here
    
    const { seq, to, iv, ct } = msg;
    if (
      typeof seq !== 'number' ||
      !Number.isInteger(seq) ||
      seq < 0 ||
      seq > room.core.lastSeq ||
      !isB64uOfLength(to, 32) ||
      !isB64uOfLength(iv, 12) ||
      b64uDecodeStrict(ct).length > 64
    ) {
      // Malformed rewrap: drop silently — the sender retries via its
      // own rewrap scan; no error channel needed.
      return;
    }

    const target = this.findByDevice(room, to);
    if (target) {
      const out: SenderServerMessage = { type: 'rewrap', seq, from: att.deviceId, iv, ct };
      target.send(JSON.stringify(out));
    }
  }

  /** Handle rewrap_req: broadcast locked seqs to the other members. */
  private handleRewrapReq(
    room: RoomState,
    ws: WebSocket,
    att: SocketAttachment,
    msg: Extract<SenderClientMessage, { type: 'rewrap_req' }>
  ): void {
    if (!att?.deviceId) return; // silent: nothing to protect here
    if (!Array.isArray(msg.seqs)) return;
    const seqs = [...new Set(msg.seqs)]
      .filter((s) => typeof s === 'number' && Number.isInteger(s) && s >= 0 && s <= room.core.lastSeq)
      .slice(0, 50);
    if (seqs.length === 0) return;
    const data = JSON.stringify({ type: 'rewrap_req', from: att.deviceId, seqs } satisfies SenderServerMessage);
    for (const peer of room.sockets) {
      if (peer === ws) continue;
      try {
        peer.send(data);
      } catch {
        // closing socket — will be cleaned up on close event
      }
    }
  }

  /** Find a socket by deviceId. */
  private findByDevice(room: RoomState, deviceId: string): WebSocket | null {
    for (const ws of room.sockets) {
      const att = (ws as SocketWithAttachment)._attachment;
      if (att?.deviceId === deviceId) return ws;
    }
    return null;
  }

  /** Broadcast message to all sockets in a room. */
  private broadcast(room: RoomState, msg: SenderServerMessage): void {
    const data = JSON.stringify(msg);
    for (const ws of room.sockets) {
      try {
        ws.send(data);
      } catch {
        // closing socket — will be cleaned up on close event
      }
    }
  }

  /** Send error message to a socket. */
  private fail(ws: WebSocket, code: SenderErrorCode, message: string): void {
    const out: SenderServerMessage = { type: 'error', code, message };
    try {
      ws.send(JSON.stringify(out));
    } catch {
      // socket already gone
    }
  }

  /** Schedule grace timeout for empty room. */
  private scheduleGraceTimeout(code: string, room: RoomState): void {
    if (room.graceTimer) clearTimeout(room.graceTimer);
    
    room.graceTimer = setTimeout(() => {
      const expiry = room.core.expiry();
      if (expiry === 'grace' || expiry === 'hard') {
        this.wipeRoom(code, room);
      }
    }, SENDER_GRACE_MS);
  }

  /** Wipe all state for a room. */
  private wipeRoom(code: string, room: RoomState): void {
    // Freeze the code in the registry BEFORE wiping (seq continues).
    this.#registryFor(code)?.recordDeath(room.core.lastSeq);
    room.core.wipe();
    
    for (const ws of room.sockets) {
      try {
        ws.close(CLOSE_EXPIRED, 'ROOM_EXPIRED');
      } catch {
        // already closing
      }
    }
    
    this.rooms.delete(code);
  }

  /** Create a room (called from SenderBackend.createRoom). */
  async createRoom(code: string): Promise<boolean> {
    if (this.rooms.has(code)) {
      return false;
    }

    const core = new SenderRoomCore();
    core.create();

    this.rooms.set(code, { code, core, sockets: new Set() });
    this.#registryFor(code)?.init(); // durable code allocation
    return true;
  }
}
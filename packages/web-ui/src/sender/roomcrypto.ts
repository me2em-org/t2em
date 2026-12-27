/**
 * Sender room crypto (Sender ТЗ §4) — the client-side half of the
 * DEK + pairwise-wrap scheme:
 *
 *   wrapKey(peer) = HKDF(ECDH(my_handle, peer_pub), salt = room code,
 *                        info = SENDER_WRAP_INFO) → AES-256-GCM key
 *   envelope      = { payload: AESGCM(DEK, plaintext),
 *                     wraps:   [ AESGCM(wrapKey(peer), DEK) for each peer ] }
 *
 * The DEK is fresh per message (`generateFileKey`), so membership
 * changes need no re-key protocol: senders simply wrap for the
 * current member list. The relay validates envelope SHAPE only.
 */
import {
  decryptAead,
  encryptAead,
  generateFileKey,
  hkdfWithInfo,
  importAeadKey,
} from '@me2em/crypto';
import {
  SENDER_WRAP_INFO,
  b64uDecodeStrict,
  b64uEncode,
  encodeUtf8,
  type SenderEnvelope,
  type SenderMember,
} from '@t2em/protocol';
import type { Handle } from '@me2em/core';

export class RoomCrypto {
  #handle: Handle;
  #deviceId: string;
  #roomCode: string;
  #secrets = new Map<string, Uint8Array>();
  #wrapKeys = new Map<string, CryptoKey>();

  constructor(handle: Handle, deviceId: string, roomCode: string) {
    this.#handle = handle;
    this.#deviceId = deviceId;
    this.#roomCode = roomCode;
  }

  get deviceId(): string {
    return this.#deviceId;
  }

  /** Precompute the pairwise secret + wrap key for a peer (idempotent). */
  async ensurePeer(pubB64u: string): Promise<CryptoKey> {
    const cached = this.#wrapKeys.get(pubB64u);
    if (cached) return cached;
    const secret = await this.#handle.deriveSharedSecret(b64uDecodeStrict(pubB64u));
    const wrapKeyBytes = await hkdfWithInfo(secret, encodeUtf8(this.#roomCode), SENDER_WRAP_INFO, 32);
    const key = await importAeadKey(wrapKeyBytes);
    this.#secrets.set(pubB64u, secret);
    this.#wrapKeys.set(pubB64u, key);
    return key;
  }

  /** Precompute wrap keys for the whole member list (minus self). */
  async ensurePeers(members: readonly SenderMember[]): Promise<void> {
    for (const m of members) {
      if (m.deviceId !== this.#deviceId) await this.ensurePeer(m.pubkey);
    }
  }

  /**
   * Encrypt `plaintext` with a fresh DEK wrapped for every peer AND
   * for the sender itself. The self-wrap (ECDH with the own public
   * key is a valid pairwise secret) is what lets the sender re-read,
   * re-archive and re-wrap their own entries later — from history
   * replay, after a refresh, or on another device. Without it the
   * sender's own feed showed "waiting for the decryption key" and
   * their entries could never be re-wrapped for late joiners.
   */
  async buildEnvelope(
    plaintext: string,
    members: readonly SenderMember[],
    opts: { tab?: number } = {},
  ): Promise<SenderEnvelope> {
    const dek = generateFileKey();
    const dekKey = await importAeadKey(dek);
    const payload = await encryptAead(dekKey, encodeUtf8(plaintext));
    const selfKey = await this.ensurePeer(this.#deviceId);
    const selfWrap = await encryptAead(selfKey, dek);
    const wraps = [{ to: this.#deviceId, iv: b64uEncode(selfWrap.iv), ct: b64uEncode(selfWrap.ciphertext) }];
    for (const m of members) {
      if (m.deviceId === this.#deviceId) continue;
      const key = this.#wrapKeys.get(m.pubkey);
      if (!key) throw new Error(`no wrap key for member ${m.deviceId.slice(0, 8)}`);
      const wrap = await encryptAead(key, dek);
      wraps.push({ to: m.deviceId, iv: b64uEncode(wrap.iv), ct: b64uEncode(wrap.ciphertext) });
    }
    return {
      v: 1,
      senderId: this.#deviceId,
      payload: { iv: b64uEncode(payload.iv), ct: b64uEncode(payload.ciphertext) },
      wraps,
      ...(opts.tab !== undefined ? { tab: opts.tab } : {}),
    };
  }

  /**
   * Decrypt an envelope addressed to me: locate my wrap (wrap.to ===
   * my deviceId), recover the DEK under my wrap key for `senderId`,
   * then open the payload. Returns null when the sender wrapped for a
   * room state that did not include me yet (late-join placeholder).
   */
  async openEnvelope(envelope: SenderEnvelope): Promise<string | null> {
    const wrap = envelope.wraps.find((w) => w.to === this.#deviceId);
    if (!wrap) return null;
    const senderKey = this.#wrapKeys.get(envelope.senderId);
    if (!senderKey) await this.ensurePeer(envelope.senderId);
    const key = senderKey ?? this.#wrapKeys.get(envelope.senderId);
    if (!key) throw new Error(`no wrap key for sender ${envelope.senderId.slice(0, 8)}`);
    const dek = await decryptAead(key, b64uDecodeStrict(wrap.ct), b64uDecodeStrict(wrap.iv));
    try {
      const dekKey = await importAeadKey(dek);
      const plaintext = await decryptAead(dekKey, b64uDecodeStrict(envelope.payload.ct), b64uDecodeStrict(envelope.payload.iv));
      return new TextDecoder().decode(plaintext);
    } finally {
      dek.fill(0); // the raw DEK must not linger (§4.4 discipline)
    }
  }

  /**
   * Open an envelope through a member re-wrap (late-joiner history
   * catch-up, Sender ТЗ §5): the DEK arrives encrypted under MY
   * pairwise key with the RE-WRAPPING peer (`fromId` — not the
   * original sender), so the wrap key is selected by `fromId`.
   */
  async openRewrapped(envelope: SenderEnvelope, fromId: string, ivB64u: string, ctB64u: string): Promise<string | null> {
    let key = this.#wrapKeys.get(fromId);
    if (!key) {
      await this.ensurePeer(fromId); // deviceId === base64url public key
      key = this.#wrapKeys.get(fromId);
    }
    if (!key) throw new Error(`no wrap key for rewrap peer ${fromId.slice(0, 8)}`);
    const dek = await decryptAead(key, b64uDecodeStrict(ctB64u), b64uDecodeStrict(ivB64u));
    try {
      const dekKey = await importAeadKey(dek);
      const plaintext = await decryptAead(dekKey, b64uDecodeStrict(envelope.payload.ct), b64uDecodeStrict(envelope.payload.iv));
      return new TextDecoder().decode(plaintext);
    } finally {
      dek.fill(0);
    }
  }

  /**
   * Re-wrap a stored envelope's DEK for a late joiner (history catch-up,
   * Sender ТЗ §5): unwrap the DEK via my own wrap, then wrap it for
   * the target member. Returns the rewrap wire payload.
   */
  async rewrapFor(
    envelope: SenderEnvelope,
    target: SenderMember,
  ): Promise<{ seqWire: { iv: string; ct: string } }> {
    const wrap = envelope.wraps.find((w) => w.to === this.#deviceId);
    if (!wrap) throw new Error('cannot rewrap an envelope I cannot read');
    let senderKey = this.#wrapKeys.get(envelope.senderId);
    if (!senderKey) {
      await this.ensurePeer(envelope.senderId);
      senderKey = this.#wrapKeys.get(envelope.senderId);
    }
    const dek = await decryptAead(senderKey!, b64uDecodeStrict(wrap.ct), b64uDecodeStrict(wrap.iv));
    try {
      if (target.deviceId !== this.#deviceId) await this.ensurePeer(target.pubkey);
      const targetKey = this.#wrapKeys.get(target.pubkey);
      if (!targetKey) throw new Error('no wrap key for rewrap target');
      const rewrapped = await encryptAead(targetKey, dek);
      return { seqWire: { iv: b64uEncode(rewrapped.iv), ct: b64uEncode(rewrapped.ciphertext) } };
    } finally {
      dek.fill(0);
    }
  }
}

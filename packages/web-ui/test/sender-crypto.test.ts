/**
 * Sender client crypto tests (Sender ТЗ §4): pairwise secrets agree,
 * DEK envelopes open for every wrapped member, and a late joiner
 * decrypts history through a member re-wrap. Runs on Node ≥ 22.6 —
 * the exact code the browser bundle ships.
 */
import { describe, expect, it } from 'vitest';
import { Identity } from '@me2em/core';
import { normalizeRoomCode, validateSenderEnvelope, type SenderMember } from '@t2em/protocol';
import { RoomCrypto } from '../src/sender/roomcrypto.js';

async function device(seedByte: number, name: string): Promise<{ member: SenderMember; crypto: RoomCrypto }> {
  const seed = new Uint8Array(64).map((_, i) => (seedByte * 31 + i) % 256);
  const identity = await Identity.fromSeed(seed);
  const handle = await identity.deriveHandle('t2em-sender');
  const deviceId = handle.getId();
  const pubkey = Buffer.from(handle.getPublicKey()).toString('base64url');
  const crypto = new RoomCrypto(handle, deviceId, '7F2K9M');
  return { member: { deviceId, pubkey, name }, crypto };
}

describe('pairwise secrets (Sender ТЗ §4)', () => {
  it('both sides derive the identical 32-byte secret', async () => {
    const a = await device(1, 'A');
    const b = await device(2, 'B');
    await a.crypto.ensurePeer(b.member.pubkey);
    await b.crypto.ensurePeer(a.member.pubkey);
    // ensurePeer caches keys, not secrets — assert via envelope round-trip instead.
    const env = await a.crypto.buildEnvelope('ping', [a.member, b.member]);
    const opened = await b.crypto.openEnvelope(env);
    expect(opened).toBe('ping');
  });
});

describe('DEK envelopes (Sender ТЗ §4)', () => {
  it('every wrapped member can open the same envelope', async () => {
    const a = await device(1, 'A');
    const b = await device(2, 'B');
    const c = await device(3, 'C');
    for (const peer of [b, c]) await a.crypto.ensurePeer(peer.member.pubkey);
    for (const peer of [a, c]) await b.crypto.ensurePeer(peer.member.pubkey);
    for (const peer of [a, b]) await c.crypto.ensurePeer(peer.member.pubkey);

    const env = await a.crypto.buildEnvelope('secret-token-αβγ', [a.member, b.member, c.member]);
    expect(env.v).toBe(1);
    expect(env.senderId).toBe(a.member.deviceId);
    expect(env.wraps).toHaveLength(3); // self-wrap + b + c
    expect(await a.crypto.openEnvelope(env)).toBe('secret-token-αβγ'); // self-wrap: sender re-reads own entry
    expect(await b.crypto.openEnvelope(env)).toBe('secret-token-αβγ');
    expect(await c.crypto.openEnvelope(env)).toBe('secret-token-αβγ');
  });

  it('a member the sender did not wrap for gets null (placeholder path)', async () => {
    const a = await device(1, 'A');
    const late = await device(9, 'Late');
    const env = await a.crypto.buildEnvelope('x', [a.member]); // no wraps for `late`
    expect(await late.crypto.openEnvelope(env)).toBeNull();
  });

  it('normalizes the room code before routing (entry-screen guard)', () => {
    expect(normalizeRoomCode(' 7f-2k 9m ')).toBe('7F2K9M');
    expect(normalizeRoomCode('ILOU12')).toBe('110V12');
  });
});

describe('late joiner re-wrap (Sender ТЗ §5 history catch-up)', () => {
  it('a present member re-wraps history so the newcomer can read it', async () => {
    const a = await device(1, 'A');
    const b = await device(2, 'B');
    const newcomer = await device(3, 'C');

    for (const peer of [b]) await a.crypto.ensurePeer(peer.member.pubkey);
    for (const peer of [a]) await b.crypto.ensurePeer(peer.member.pubkey);

    // A pastes while the newcomer is not in the room yet.
    const env = await a.crypto.buildEnvelope('old message', [a.member, b.member]);

    // Present member B re-wraps the DEK for the newcomer.
    for (const peer of [a, newcomer]) await b.crypto.ensurePeer(peer.member.pubkey);
    const { seqWire } = await b.crypto.rewrapFor(env, newcomer.member);
    expect(seqWire.iv.length).toBeGreaterThan(0);
    expect(seqWire.ct.length).toBeGreaterThan(0);

    // The newcomer opens through B's rewrap: the DEK was wrapped under
    // the pairwise key B↔newcomer, so `from` selects the wrap key.
    for (const peer of [b]) await newcomer.crypto.ensurePeer(peer.member.pubkey);
    expect(await newcomer.crypto.openRewrapped(env, b.member.deviceId, seqWire.iv, seqWire.ct)).toBe('old message');
  });

  it('rewrap refuses envelopes the member cannot read', async () => {
    const a = await device(1, 'A');
    const outsider = await device(4, 'X');
    const env = await a.crypto.buildEnvelope('private', [a.member]);
    await expect(outsider.crypto.rewrapFor(env, outsider.member)).rejects.toThrow(/cannot read/);
  });
});

describe('self-wrap (sender reads and re-wraps their own entries)', () => {
  it('a solo paste carries a single self-wrap, validates, and opens for the sender', async () => {
    const a = await device(1, 'A');
    const env = await a.crypto.buildEnvelope('solo note', []);
    expect(env.wraps).toHaveLength(1);
    expect(env.wraps[0]?.to).toBe(a.member.deviceId);
    // The relay accepts the solo-room paste (0 recipient wraps).
    expect(() => validateSenderEnvelope(env)).not.toThrow();
    expect(await a.crypto.openEnvelope(env)).toBe('solo note');
  });

  it('the sender re-wraps their OWN envelope for a late joiner', async () => {
    const a = await device(1, 'A');
    const late = await device(5, 'Late');
    const env = await a.crypto.buildEnvelope('mine', [a.member]);
    const { seqWire } = await a.crypto.rewrapFor(env, late.member);
    expect(await late.crypto.openRewrapped(env, a.member.deviceId, seqWire.iv, seqWire.ct)).toBe('mine');
  });
});

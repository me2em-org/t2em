/**
 * SenderRoomCore tests — the pure room state machine (Sender ТЗ §5):
 * allocation, membership caps, grace/hard expiry, FIFO history.
 * The Durable Object adds only persistence + WS plumbing on top.
 */
import { describe, expect, it } from 'vitest';
import { SENDER_GRACE_MS, SENDER_MAX_HISTORY, SENDER_MAX_LIFETIME_MS, type SenderEnvelope } from '@t2em/protocol';
import { SenderRoomCore, sanitizeName } from '../src/sender/room-core.js';

const T0 = 1_700_000_000_000;

/** Fixed clock: rooms see exactly `t` ms since T0. */
function roomAt(t: number): SenderRoomCore {
  return new SenderRoomCore(() => T0 + t);
}

function envelope(senderId: string): SenderEnvelope {
  return { v: 1, senderId, payload: { iv: 'a'.repeat(16), ct: 'b'.repeat(64) }, wraps: [] as never };
}

describe('allocation (Sender ТЗ §3, §5)', () => {
  it('does not exist until created; join refuses unallocated codes', () => {
    const room = roomAt(0);
    expect(room.exists()).toBe(false);
    expect(room.expiry()).toBe('grace'); // never created → nothing to keep
    const res = room.join({ deviceId: 'd1', pubkey: 'd1', name: 'A', joinedAt: T0 });
    expect(res).toEqual({ ok: false, code: 'ROOM_NOT_FOUND' });
  });

  it('create() is idempotent and pins createdAt', () => {
    const room = roomAt(0);
    room.create();
    const first = room.createdAt;
    room.create();
    expect(room.createdAt).toBe(first);
    expect(room.exists()).toBe(true);
  });
});

describe('membership (Sender ТЗ §7)', () => {
  function filledRoom(count: number): SenderRoomCore {
    const room = roomAt(0);
    room.create();
    for (let i = 0; i < count; i++) {
      const id = `dev${i}`;
      const res = room.join({ deviceId: id, pubkey: id, name: `N${i}`, joinedAt: T0 });
      if (!res.ok) throw new Error(`join ${i} failed: ${res.code}`);
    }
    return room;
  }

  it('accepts up to SENDER_MAX_MEMBERS devices, then refuses with ROOM_FULL', () => {
    const room = filledRoom(8);
    const overflow = room.join({ deviceId: 'dev8', pubkey: 'dev8', name: 'X', joinedAt: T0 });
    expect(overflow).toEqual({ ok: false, code: 'ROOM_FULL' });
    expect(room.members.size).toBe(8);
  });

  it('a reconnecting device replaces its entry, not a new seat', () => {
    const room = filledRoom(8);
    const res = room.join({ deviceId: 'dev3', pubkey: 'dev3', name: 'N3-new', joinedAt: T0 + 1 });
    expect(res).toEqual({ ok: true, replaced: true });
    expect(room.members.size).toBe(8);
    expect(room.members.get('dev3')?.name).toBe('N3-new');
  });

  it('leave removes the member; the last one arms the grace clock', () => {
    const room = filledRoom(2);
    expect(room.leave('dev0')).toBe(true);
    expect(room.lastLeaveAt).toBeNull(); // someone is still in
    expect(room.leave('dev1')).toBe(true);
    expect(room.lastLeaveAt).toBe(T0); // now empty → grace starts
    expect(room.leave('dev0')).toBe(false); // idempotent
  });

  it('join inside the grace window revives the room', () => {
    const room = filledRoom(1);
    room.leave('dev0');
    const res = room.join({ deviceId: 'dev1', pubkey: 'dev1', name: 'B', joinedAt: T0 });
    expect(res).toEqual({ ok: true, replaced: false });
    expect(room.expiry()).toBe('none');
  });
});

describe('expiry (Sender ТЗ §7: 24h grace, 7d cap)', () => {
  it('grace decays exactly after SENDER_GRACE_MS of emptiness', () => {
    const room = roomAt(0);
    room.create();
    room.join({ deviceId: 'd1', pubkey: 'd1', name: 'A', joinedAt: T0 });
    room.leave('d1'); // lastLeaveAt = T0
    // Clone the frozen state onto cores with different clocks.
    const cloneAt = (t: number): SenderRoomCore => {
      const c = new SenderRoomCore(() => T0 + t);
      c.createdAt = room.createdAt;
      c.lastLeaveAt = room.lastLeaveAt;
      return c;
    };
    expect(cloneAt(0).expiry()).toBe('none');
    expect(cloneAt(SENDER_GRACE_MS - 1).expiry()).toBe('none');
    expect(cloneAt(SENDER_GRACE_MS).expiry()).toBe('grace');
  });

  it('hard cap wins over activity after the 7-day lifetime', () => {
    const room = roomAt(0);
    room.create();
    room.join({ deviceId: 'd1', pubkey: 'd1', name: 'A', joinedAt: T0 });
    const late = roomAt(SENDER_MAX_LIFETIME_MS);
    late.createdAt = room.createdAt;
    late.members.set('d1', { deviceId: 'd1', pubkey: 'd1', name: 'A', joinedAt: T0 });
    expect(late.expiry()).toBe('hard');
  });

  it('an active room is never in grace expiry', () => {
    const room = roomAt(SENDER_GRACE_MS * 5);
    room.create();
    room.join({ deviceId: 'd1', pubkey: 'd1', name: 'A', joinedAt: T0 });
    expect(room.expiry()).toBe('none'); // occupied → no grace countdown
  });
});

describe('history (Sender ТЗ §7: FIFO 50)', () => {
  it('stores pastes with monotonic seq and trims to the cap', () => {
    const room = roomAt(0);
    room.create();
    for (let i = 0; i < SENDER_MAX_HISTORY + 10; i++) {
      room.addPaste(envelope(`dev${i}`));
    }
    expect(room.history).toHaveLength(SENDER_MAX_HISTORY);
    expect(room.history[0].seq).toBe(11); // oldest 10 evicted
    expect(room.history.at(-1)?.seq).toBe(60);
    expect(room.lastSeq).toBe(60);
  });

  it('historyAfter returns entries newer than the cursor', () => {
    const room = roomAt(0);
    room.create();
    for (let i = 0; i < 3; i++) room.addPaste(envelope('d1'));
    expect(room.historyAfter(undefined)).toHaveLength(3);
    expect(room.historyAfter(2)).toHaveLength(1);
    expect(room.historyAfter(3)).toHaveLength(0);
  });
});

describe('revival (stage-2 durable registry)', () => {
  it('revive() starts a fresh lifetime and continues the seq counter', () => {
    const room = roomAt(0);
    room.create();
    room.addPaste(envelope('d1'));
    room.addPaste(envelope('d1'));
    expect(room.lastSeq).toBe(2);

    const revived = roomAt(SENDER_MAX_LIFETIME_MS + 1);
    revived.revive(2);
    expect(revived.exists()).toBe(true);
    expect(revived.createdAt).toBe(T0 + SENDER_MAX_LIFETIME_MS + 1); // fresh 7-day clock
    expect(revived.lastSeq).toBe(2); // continues, no seq collision
    expect(revived.history).toHaveLength(0); // clients hydrate from local archives
    expect(revived.expiry()).toBe('none');
    expect(revived.addPaste(envelope('d1'))).toBe(3);
  });

  it('a revived room follows the normal grace lifecycle again', () => {
    const room = roomAt(0);
    room.revive(7);
    room.join({ deviceId: 'd1', pubkey: 'd1', name: 'A', joinedAt: T0 });
    expect(room.leave('d1')).toBe(true);
    expect(room.expiry()).toBe('none');
    expect(roomAt(SENDER_GRACE_MS).expiry()).toBe('grace');
  });
});

describe('helpers', () => {
  it('sanitizeName strips control characters, caps length, falls back', () => {
    expect(sanitizeName('  Alice \u0007 iPad ')).toBe('Alice  iPad');
    expect(sanitizeName('x'.repeat(100))).toHaveLength(32);
    expect(sanitizeName(undefined)).toBe('Device');
    expect(sanitizeName('\u0000\u001f')).toBe('Device');
  });
});

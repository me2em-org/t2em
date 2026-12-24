/**
 * SenderRegistryCore tests — the pure durable-registry state machine
 * (stage-2 room persistence): allocation, founder claim, death/revive
 * entitlement, registry expiry. The DO adds only SQLite + alarm
 * plumbing on top.
 */
import { describe, expect, it } from 'vitest';
import { REGISTRY_LIFETIME_MS, SenderRegistryCore } from '../src/sender/registry-core.js';

const T0 = 1_700_000_000_000;

/** 43 chars of base64url = exactly 32 bytes (valid device key shape). */
const D1 = 'A'.repeat(43);
const D2 = 'B'.repeat(43);
const GARBAGE = 'javascript:alert(1)';

function regAt(t: number): SenderRegistryCore {
  return new SenderRegistryCore(() => T0 + t);
}

describe('allocation and founder claim', () => {
  it('has no entry until init(); init is idempotent', () => {
    const reg = regAt(0);
    expect(reg.exists()).toBe(false);
    reg.init();
    expect(reg.exists()).toBe(true);
    expect(reg.entry()).toMatchObject({ founder: null, members: [], lastSeq: 0, diedAt: null });
    reg.init();
    expect(reg.entry()?.createdAt).toBe(T0); // first allocation wins
  });

  it('addMember never creates the entry — unallocated codes are unclaimable', () => {
    const reg = regAt(0);
    expect(reg.addMember(D1)).toBe(false);
    expect(reg.exists()).toBe(false);
  });

  it('the first joiner claims founder; duplicates are no-ops', () => {
    const reg = regAt(0);
    reg.init();
    expect(reg.addMember(D2)).toBe(true);
    expect(reg.entry()?.founder).toBe(D2);
    expect(reg.addMember(D2)).toBe(true);
    expect(reg.entry()?.members).toEqual([D2]);
    expect(reg.addMember(D1)).toBe(true);
    expect(reg.entry()?.members).toEqual([D2, D1]);
    expect(reg.entry()?.founder).toBe(D2); // unchanged
  });

  it('rejects garbage device ids', () => {
    const reg = regAt(0);
    reg.init();
    expect(reg.addMember(GARBAGE)).toBe(false);
    expect(reg.addMember('A'.repeat(42))).toBe(false); // wrong byte length
    expect(reg.entry()?.members).toEqual([]);
  });
});

describe('death and revival (anti-squatting core)', () => {
  it('records death freezing lastSeq; only a member may revive', () => {
    const reg = regAt(0);
    reg.init();
    reg.addMember(D1);
    reg.recordDeath(42);
    expect(reg.entry()?.diedAt).toBe(T0);
    expect(reg.entry()?.lastSeq).toBe(42);
    expect(reg.revive(GARBAGE)).toEqual({ ok: false });
    expect(reg.revive(D2)).toEqual({ ok: false }); // knows the code, never joined
    expect(reg.revive(D1)).toEqual({ ok: true, lastSeq: 42 });
    expect(reg.entry()?.diedAt).toBeNull(); // alive again
  });

  it('revive on an unknown code is denied', () => {
    const reg = regAt(0);
    expect(reg.revive(D1)).toEqual({ ok: false });
  });

  it('recordDeath on an unknown entry is a no-op', () => {
    const reg = regAt(0);
    reg.recordDeath(5);
    expect(reg.exists()).toBe(false);
  });
});

describe('registry expiry (revive window)', () => {
  /** One core over a mutable clock (expiry must be observed on the SAME entry). */
  function regWithClock(): { reg: SenderRegistryCore; at: (delta: number) => void } {
    let delta = 0;
    const reg = new SenderRegistryCore(() => T0 + delta);
    return { reg, at: (d: number) => (delta = d) };
  }

  it('an unclaimed allocation expires REGISTRY_LIFETIME_MS after creation', () => {
    const { reg, at } = regWithClock();
    reg.init();
    at(REGISTRY_LIFETIME_MS - 1);
    expect(reg.expired()).toBe(false);
    at(REGISTRY_LIFETIME_MS);
    expect(reg.expired()).toBe(true);
  });

  it('a claimed, living room never expires', () => {
    const { reg, at } = regWithClock();
    reg.init();
    reg.addMember(D1);
    at(REGISTRY_LIFETIME_MS * 10);
    expect(reg.expired()).toBe(false);
  });

  it('a dead room expires REGISTRY_LIFETIME_MS after its death', () => {
    const { reg, at } = regWithClock();
    reg.init();
    reg.addMember(D1);
    at(5_000);
    reg.recordDeath(1);
    at(5_000 + REGISTRY_LIFETIME_MS - 1);
    expect(reg.expired()).toBe(false);
    at(5_000 + REGISTRY_LIFETIME_MS);
    expect(reg.expired()).toBe(true);
    // Revival resets the window.
    reg.revive(D1);
    expect(reg.expired()).toBe(false);
  });
});

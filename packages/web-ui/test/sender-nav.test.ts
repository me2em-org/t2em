/**
 * Navigation regression tests for the sender entry screen: every
 * `location.assign` sink is guarded by the literal `ROOM_CODE_RE` /
 * pathname allowlist (CodeQL js/xss-through-dom fix). The tests drive
 * the real `initEntry` entry point over stubbed DOM globals — no src
 * changes, so the shipped bundle stays byte-identical.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { initEntry } from '../src/sender/entryui.js';

const IDS = ['sender-create', 'sender-join', 'sender-code', 'sender-entry-error', 'sender-join-form'] as const;

interface FakeEl {
  value: string;
  textContent: string;
  hidden: boolean;
  disabled: boolean;
  listeners: Record<string, (ev?: { key?: string; preventDefault?: () => void }) => void>;
  addEventListener(type: string, fn: (ev?: { key?: string; preventDefault?: () => void }) => void): void;
}

function fakeEl(): FakeEl {
  const el: FakeEl = {
    value: '',
    textContent: '',
    hidden: true,
    disabled: false,
    listeners: {},
    addEventListener(type, fn) {
      el.listeners[type] = fn;
    },
  };
  return el;
}

const els: Record<string, FakeEl> = {};
let assign: ReturnType<typeof vi.fn>;

const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 0));

/** Stub DOM globals and mount a fresh entry screen with the given ?code= search. */
function mount(search = ''): void {
  for (const id of IDS) els[id] = fakeEl();
  assign = vi.fn();
  vi.stubGlobal('document', { getElementById: (id: string) => els[id] ?? null });
  vi.stubGlobal('location', { origin: 'https://relay.test', search, assign });
}

function stubFetch(body: { ok: boolean; url?: string }): void {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => ({ ok: body.ok, json: async () => ({ url: body.url }) })),
  );
}

beforeEach(() => mount());
afterEach(() => vi.unstubAllGlobals());

describe('sender entry navigation sinks', () => {
  it('join navigates for a valid hand-typed code (form submit / Join button)', () => {
    initEntry();
    els['sender-code'].value = '7F2K9M';
    els['sender-join-form'].listeners['submit']({ preventDefault: () => {} });
    expect(assign).toHaveBeenCalledTimes(1);
    expect(assign).toHaveBeenCalledWith('/sender/7F2K9M');
    expect(els['sender-entry-error'].hidden).toBe(true);
  });

  it('join navigates for a valid code via Enter (prevents the form reload)', () => {
    initEntry();
    els['sender-code'].value = 'ABCDEF';
    els['sender-code'].listeners['keydown']({ key: 'Enter', preventDefault: () => {} });
    expect(assign).toHaveBeenCalledWith('/sender/ABCDEF');
  });

  it('the Join button starts disabled and enables once a candidate code is typed', () => {
    initEntry();
    expect(els['sender-join'].disabled).toBe(true);
    els['sender-code'].value = '7F2K9M';
    els['sender-code'].listeners['input']();
    expect(els['sender-join'].disabled).toBe(false);
    els['sender-code'].value = '';
    els['sender-code'].listeners['input']();
    expect(els['sender-join'].disabled).toBe(true);
  });

  it('join normalizes separators and Crockford confusables before navigating', () => {
    initEntry();
    els['sender-code'].value = 'abo123';
    els['sender-join-form'].listeners['submit']({ preventDefault: () => {} });
    expect(assign).toHaveBeenCalledWith('/sender/AB0123');
  });

  it('join shows the error and never navigates for malformed or oversized input', () => {
    initEntry();
    for (const bad of ['', 'ABC12!', 'ABC12', '0'.repeat(65), 'javascript:alert(1)']) {
      assign.mockClear();
      els['sender-entry-error'].hidden = true;
      els['sender-code'].value = bad;
      els['sender-join-form'].listeners['submit']({ preventDefault: () => {} });
      expect(assign).not.toHaveBeenCalled();
      expect(els['sender-entry-error'].hidden).toBe(false);
      expect(els['sender-entry-error'].textContent).toContain('6 characters');
    }
  });

  it('create navigates to the guarded pathname of the relay response URL', async () => {
    stubFetch({ ok: true, url: 'https://relay.test/sender/7F2K9M' });
    initEntry();
    els['sender-create'].listeners['click']();
    await tick();
    await tick();
    expect(assign).toHaveBeenCalledTimes(1);
    expect(assign).toHaveBeenCalledWith('/sender/7F2K9M');
    expect(els['sender-entry-error'].hidden).toBe(true);
  });

  it('create surfaces a bad response URL instead of navigating', async () => {
    stubFetch({ ok: true, url: 'javascript:alert(1)' });
    initEntry();
    els['sender-create'].listeners['click']();
    await tick();
    await tick();
    expect(assign).not.toHaveBeenCalled();
    expect(els['sender-create'].disabled).toBe(false);
    expect(els['sender-entry-error'].textContent).toContain('Could not create');
  });

  it('create surfaces an HTTP failure instead of navigating', async () => {
    stubFetch({ ok: false });
    initEntry();
    els['sender-create'].listeners['click']();
    await tick();
    await tick();
    expect(assign).not.toHaveBeenCalled();
    expect(els['sender-create'].disabled).toBe(false);
    expect(els['sender-entry-error'].textContent).toContain('Could not create');
  });

  it('?code= prefill normalizes and joins automatically', () => {
    mount('?code=ab-cd.ef');
    initEntry();
    expect(els['sender-code'].value).toBe('ABCDEF');
    expect(assign).toHaveBeenCalledWith('/sender/ABCDEF');
  });

  it('?code= prefill never navigates for garbage', () => {
    mount('?code=javascript:alert(1)');
    initEntry();
    expect(assign).not.toHaveBeenCalled();
    expect(els['sender-code'].value).toBe('');
    mount('?code=ABC12!');
    initEntry();
    expect(assign).not.toHaveBeenCalled();
    expect(els['sender-code'].value).toBe('');
  });
});

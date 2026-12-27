/**
 * Sender protocol tests — room codes, envelope validation, SAS
 * fingerprint (Sender ТЗ §3–§5).
 */
import { describe, expect, it } from 'vitest';
import {
  SENDER_ALPHABET,
  SENDER_CODE_LENGTH,
  SENDER_MAX_MEMBERS,
  SENDER_MAX_TABS,
  SenderValidationError,
  b64uEncode,
  generateRoomCode,
  isRoomCode,
  joinMessagePayload,
  normalizeRoomCode,
  roomFingerprint,
  validateSenderEnvelope,
} from '../src/index.js';

const randomKey = (n: number): string => b64uEncode(crypto.getRandomValues(new Uint8Array(n)));

function validEnvelope(overrides: Partial<Record<string, unknown>> = {}): Record<string, unknown> {
  return {
    v: 1,
    senderId: randomKey(32),
    payload: { iv: randomKey(12), ct: b64uEncode(crypto.getRandomValues(new Uint8Array(80))) },
    wraps: [{ to: randomKey(32), iv: randomKey(12), ct: b64uEncode(crypto.getRandomValues(new Uint8Array(48))) }],
    ...overrides,
  };
}

describe('room codes (Sender ТЗ §3)', () => {
  it('generates valid 6-char Crockford codes', () => {
    for (let i = 0; i < 200; i++) {
      const code = generateRoomCode();
      expect(code).toHaveLength(SENDER_CODE_LENGTH);
      expect(isRoomCode(code)).toBe(true);
      for (const ch of code) expect(SENDER_ALPHABET).toContain(ch);
    }
  });

  it('excludes confusable letters from the alphabet', () => {
    expect(SENDER_ALPHABET).not.toContain('I');
    expect(SENDER_ALPHABET).not.toContain('L');
    expect(SENDER_ALPHABET).not.toContain('O');
    expect(SENDER_ALPHABET).not.toContain('U');
    expect(SENDER_ALPHABET).toHaveLength(32);
  });

  it('normalizes human-typed codes (case, separators, confusables)', () => {
    expect(normalizeRoomCode('abc de')).toBeNull(); // 5 chars after cleanup
    expect(normalizeRoomCode('abcd ef1')).toBeNull(); // 7 chars after cleanup
    expect(normalizeRoomCode('7F2K9M')).toBe('7F2K9M');
    expect(normalizeRoomCode('7f2k9m')).toBe('7F2K9M');
    expect(normalizeRoomCode('7f-2k 9m')).toBe('7F2K9M');
    expect(normalizeRoomCode('ILOU1I')).toBe('110V11'); // I,L→1; O→0; U→V
    expect(normalizeRoomCode('0O0O0O')).toBe('000000');
    expect(normalizeRoomCode('ABC123')).toBe('ABC123'); // already valid
    expect(normalizeRoomCode('ABC12#')).toBeNull(); // junk char
    expect(normalizeRoomCode('')).toBeNull();
  });

  it('rejects wrong shapes in isRoomCode', () => {
    expect(isRoomCode('ABCDEF')).toBe(true);
    expect(isRoomCode('ABCDE')).toBe(false);
    expect(isRoomCode('ABCDEFG')).toBe(false);
    expect(isRoomCode('ABCDEI')).toBe(false); // I excluded
    expect(isRoomCode('abcde')).toBe(false); // lowercase not normalized
  });
});

describe('join signature payload (Sender ТЗ §4)', () => {
  it('binds code, device id and timestamp', () => {
    const payload = joinMessagePayload('7F2K9M', 'dev', 1234);
    expect(new TextDecoder().decode(payload)).toBe('t2em-sender/v1/join|7F2K9M|dev|1234');
  });
});

describe('room fingerprint (SAS, Sender ТЗ §4)', () => {
  it('is deterministic per membership set and order-independent', async () => {
    const a = ['bbb', 'aaa', 'ccc'];
    const b = ['aaa', 'ccc', 'bbb'];
    expect(await roomFingerprint(a)).toBe(await roomFingerprint(b));
  });

  it('differs when the membership set differs and matches XXXX-XXXX', async () => {
    const sas = await roomFingerprint(['aaa', 'bbb']);
    expect(sas).toMatch(/^[0-9A-F]{4}-[0-9A-F]{4}$/);
    expect(await roomFingerprint(['aaa', 'bbb', 'ccc'])).not.toBe(sas);
  });
});

describe('validateSenderEnvelope (relay-side structural checks)', () => {
  it('accepts a well-formed envelope unchanged', () => {
    const env = validEnvelope();
    expect(validateSenderEnvelope(env)).toEqual(env);
  });

  it('rejects wrong version, shape and key lengths', () => {
    expect(() => validateSenderEnvelope(null)).toThrow(SenderValidationError);
    expect(() => validateSenderEnvelope(validEnvelope({ v: 2 }))).toThrow(/UNSUPPORTED_VERSION/);
    expect(() => validateSenderEnvelope(validEnvelope({ senderId: 'short' }))).toThrow(/INVALID_LENGTH/);
    // ct = 12 bytes is shorter than a GCM tag (16) → invalid length.
    expect(() =>
      validateSenderEnvelope(validEnvelope({ payload: { iv: randomKey(12), ct: randomKey(12) } })),
    ).toThrow(/INVALID_LENGTH/);
    expect(() =>
      validateSenderEnvelope(validEnvelope({ payload: { iv: randomKey(16), ct: b64uEncode(new Uint8Array(80)) } })),
    ).toThrow(/INVALID_IV/);
  });

  it('rejects oversized payloads and bad wraps', () => {
    // getRandomValues is capped at 65536 bytes per call — content does
    // not matter here, only the decoded length does.
    const huge = b64uEncode(new Uint8Array(101 * 1024 + 17).fill(7));
    expect(() =>
      validateSenderEnvelope(validEnvelope({ payload: { iv: randomKey(12), ct: huge } })),
    ).toThrow(/PAYLOAD_TOO_LARGE/);
    // Zero wraps is legal since the self-wrap change: a lone sender
    // may paste before anyone else joins (solo-room paste).
    expect(validateSenderEnvelope(validEnvelope({ wraps: [] })).wraps).toEqual([]);
    expect(() => validateSenderEnvelope(validEnvelope({ wraps: [{ to: 'x', iv: randomKey(12), ct: randomKey(48) }] })))
      .toThrow(/INVALID_LENGTH/);
  });

  it('caps the wrap count at maxWraps (self-wrap included)', () => {
    const manyWraps = Array.from({ length: SENDER_MAX_MEMBERS + 1 }, () => ({
      to: randomKey(32),
      iv: randomKey(12),
      ct: b64uEncode(crypto.getRandomValues(new Uint8Array(48))),
    }));
    expect(() => validateSenderEnvelope(validEnvelope({ wraps: manyWraps }))).toThrow(/MALFORMED/);
    expect(() =>
      validateSenderEnvelope(validEnvelope({ wraps: manyWraps.slice(0, SENDER_MAX_MEMBERS) })),
    ).not.toThrow();
  });

  it('validates the optional tab tag (1..SENDER_MAX_TABS, absent ok)', () => {
    // Absent = tab 1 on the client; the relay passes the field through.
    expect(validateSenderEnvelope(validEnvelope()).tab).toBeUndefined();
    for (let tab = 1; tab <= SENDER_MAX_TABS; tab++) {
      expect(validateSenderEnvelope(validEnvelope({ tab })).tab).toBe(tab);
    }
    expect(() => validateSenderEnvelope(validEnvelope({ tab: 0 }))).toThrow(/MALFORMED/);
    expect(() => validateSenderEnvelope(validEnvelope({ tab: SENDER_MAX_TABS + 1 }))).toThrow(/MALFORMED/);
    expect(() => validateSenderEnvelope(validEnvelope({ tab: 2.5 }))).toThrow(/MALFORMED/);
    expect(() => validateSenderEnvelope(validEnvelope({ tab: '1' }))).toThrow(/MALFORMED/);
  });

  it('renders the taxonomy code into the message (integration by code)', () => {
    try {
      validateSenderEnvelope({ v: 9 });
      expect.unreachable();
    } catch (err) {
      expect((err as SenderValidationError).code).toBe('UNSUPPORTED_VERSION');
      expect((err as Error).message.startsWith('UNSUPPORTED_VERSION:')).toBe(true);
    }
  });
});

// ---------------------------------------------------------------------------
// Room-code normalization / validation — regression guards for the
// navigation-sink fix (CodeQL js/xss-through-dom): every value that can
// reach a URL-navigation sink must come from this allowlist.
// ---------------------------------------------------------------------------

describe('room-code normalization and validation', () => {
  it('isRoomCode accepts exactly SENDER_ALPHABET × SENDER_CODE_LENGTH', () => {
    expect(SENDER_ALPHABET.length).toBe(32);
    for (const ch of SENDER_ALPHABET) {
      expect(isRoomCode(ch.repeat(SENDER_CODE_LENGTH))).toBe(true);
      expect(isRoomCode(ch)).toBe(false); // wrong length
    }
  });

  it('isRoomCode rejects the Crockford confusables and wrong lengths', () => {
    for (const ch of ['I', 'L', 'O', 'U']) {
      expect(isRoomCode(ch.repeat(SENDER_CODE_LENGTH))).toBe(false);
    }
    expect(isRoomCode('0'.repeat(SENDER_CODE_LENGTH - 1))).toBe(false);
    expect(isRoomCode('0'.repeat(SENDER_CODE_LENGTH + 1))).toBe(false);
    expect(isRoomCode('')).toBe(false);
    expect(isRoomCode('abc123')).toBe(false); // lowercase — not normalized
  });

  it('normalizeRoomCode returns only allowlisted codes (200 generated)', () => {
    for (let i = 0; i < 200; i++) {
      const code = normalizeRoomCode(generateRoomCode());
      expect(code).not.toBeNull();
      expect(isRoomCode(code as string)).toBe(true);
    }
  });

  it('normalizeRoomCode maps separators and confusables before validating', () => {
    expect(normalizeRoomCode('ab-cd.ef')).toBe('ABCDEF');
    expect(normalizeRoomCode('abo123')).toBe('AB0123'); // O → 0
    expect(normalizeRoomCode('ILou11')).toBe('110V11'); // I→1, L→1, O→0, U→V
    expect(normalizeRoomCode('7F 2K 9M')).toBe('7F2K9M');
    expect(normalizeRoomCode('abc')).toBeNull();
  });

  it('normalizeRoomCode rejects URL-shaped garbage', () => {
    expect(normalizeRoomCode('javascript:alert(1)')).toBeNull();
    expect(normalizeRoomCode('https://evil.test/sender/ABC123')).toBeNull();
    expect(normalizeRoomCode('/sender/ABC123')).toBeNull();
  });

  it('normalizeRoomCode caps input length at 64 chars', () => {
    // 64 chars total: the cap allows it, normalization strips the padding
    // and the code still survives — boundary is inclusive.
    expect(normalizeRoomCode('7F2K9M' + ' '.repeat(58))).toBe('7F2K9M');
    // 65 chars: rejected by the length cap before any replacement runs.
    expect(normalizeRoomCode('7F2K9M' + ' '.repeat(59))).toBeNull();
    expect(normalizeRoomCode('0'.repeat(65))).toBeNull();
  });
});

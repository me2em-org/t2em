/**
 * Ручной тест D3 — побитовая совместимость с общими векторами (ТЗ §4.5,
 * расширенный набор ТЗ v2.1 fix #23). Запуск из корня репо (нужен
 * `pnpm -r build`):  node docs/manual-tests/js/vectors_check.mjs
 *
 * Зеркало packages/protocol/test/vectors.test.ts на продакшн-дистрибутиве:
 *  - позитивные векторы открываются через §3.6 фасад unpackDrop до точного
 *    plaintext (plaintext_utf8 или b64u-поле для больших);
 *  - негативные/cross-mode векторы обязаны упасть с pinned-кодом таксономии;
 *  - Ed25519-конверсия, sender-signature, key-schedule и fingerprint-пины
 *    воспроизводятся бит-в-бит.
 * Зависимостей нет: node:fs + продакшн-дистрибутив @t2em/protocol +
 * @me2em/crypto (root node_modules).
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const proto = await import(new URL('packages/protocol/dist/index.js', `file://${ROOT}`));
const crypto_ = await import('@me2em/crypto');

const {
  FINGERPRINT_LENGTH, HKDF_INFO_DROP_V1,
  b64uDecodeStrict, b64uEncode, encodeUtf8,
  fingerprintPubKey, packDropAsym, packDropSym, unpackDrop,
  unpackDropAsym, unpackDropSym, validateEnvelope,
} = proto;
const { ed25519PrivToX25519, hkdfWithInfo, importAeadKey, verifyRaw, x25519SharedSecret } = crypto_;

const file = JSON.parse(readFileSync(new URL('vectors/t2em-drop.v1.json', `file://${ROOT}`), 'utf8'));
const okVectors = file.vectors.filter((v) => v.expected === 'ok');
const errorVectors = file.vectors.filter((v) => v.expected === 'error');

let failed = 0;
const check = (ok, label) => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}`);
  if (!ok) { failed++; process.exitCode = 1; }
};
const eqBytes = (a, b) =>
  a instanceof Uint8Array && b instanceof Uint8Array && a.length === b.length && a.every((x, i) => x === b[i]);
const expectedPlaintext = (v) =>
  v.plaintext_b64u !== undefined ? b64uDecodeStrict(v.plaintext_b64u) : encodeUtf8(v.plaintext_utf8);

// --- мета файла: протокол v1, замороженный HKDF info, длина отпечатка ---
check(file.protocol === 1, `мета: protocol=${file.protocol}`);
check(file.hkdf_info === HKDF_INFO_DROP_V1, `мета: hkdf_info заморожен (${HKDF_INFO_DROP_V1})`);
check(file.fingerprint_length === 16 && file.fingerprint_length === FINGERPRINT_LENGTH,
  `мета: fingerprint_length=16 (в файле ${file.fingerprint_length})`);

// --- позитивные векторы через §3.6 фасад ---
for (const v of okVectors) {
  const size = v.plaintext_b64u !== undefined
    ? `${b64uDecodeStrict(v.plaintext_b64u).length} B`
    : `"${v.plaintext_utf8}"`;
  try {
    const envelope = validateEnvelope(v.envelope);
    const pt = envelope.mode === 'sym'
      ? await unpackDrop(envelope, { mode: 'sym', symKey: b64uDecodeStrict(v.sym_key) })
      : await unpackDrop(envelope, { mode: 'x25519', recipientPrivkey: b64uDecodeStrict(v.recipient_privkey) });
    check(eqBytes(new Uint8Array(pt), expectedPlaintext(v)), `${v.name} (${v.envelope.mode}) -> ${size}`);
  } catch (e) {
    check(false, `${v.name} -> исключение: ${e.message}`);
  }
}

// --- негативные и cross-mode: обязаны упасть с pinned-кодом ---
for (const v of errorVectors) {
  let threw = null;
  try {
    const validated = validateEnvelope(v.envelope);
    const options = v.sym_key !== undefined
      ? { mode: 'sym', symKey: b64uDecodeStrict(v.sym_key) }
      : { mode: 'x25519', recipientPrivkey: b64uDecodeStrict(v.recipient_privkey) };
    await unpackDrop(validated, options);
  } catch (e) {
    threw = e;
  }
  check(threw !== null && threw.code === v.error_code,
    `${v.name} -> отказ с кодом ${v.error_code}${threw && threw.code !== v.error_code ? ` (got ${threw.code ?? threw.message})` : ''}`);
}

// --- Ed25519-конверсия получателя бит-в-бит ---
const ev = okVectors.find((x) => x.name === 'mode-a-ed25519-recv');
if (ev) {
  const converted = ed25519PrivToX25519(b64uDecodeStrict(ev.recipient_ed25519_privkey));
  check(b64uEncode(converted) === ev.recipient_privkey, 'mode-a-ed25519-recv: конверсия бит-в-бит');
}

// --- sender-signature: верификация по конвенции + тамперинг закрывается ---
const sv = okVectors.find((x) => x.name === 'mode-a-sender-signed');
if (sv) {
  const env = validateEnvelope(sv.envelope);
  const message = encodeUtf8(`${env.ephemeralPubKey}.${env.ciphertext}.${env.iv}`);
  check(verifyRaw(b64uDecodeStrict(env.senderPubKey), message, b64uDecodeStrict(env.senderSignature)) === true,
    'mode-a-sender-signed: подпись верна');
  check(verifyRaw(b64uDecodeStrict(env.senderPubKey), encodeUtf8('tampered'), b64uDecodeStrict(env.senderSignature)) === false,
    'mode-a-sender-signed: тамперинг отвергнут');
}

// --- key-schedule Mode A пере-выводится бит-в-бит из фиксированного материала ---
const kv = okVectors.find((x) => x.envelope.mode === 'x25519');
if (kv) {
  const shared = x25519SharedSecret(b64uDecodeStrict(kv.ephemeral_privkey), b64uDecodeStrict(kv.recipient_pubkey));
  const salt = new Uint8Array([...b64uDecodeStrict(kv.envelope.ephemeralPubKey), ...b64uDecodeStrict(kv.recipient_pubkey)]);
  const aesKey = await importAeadKey(await hkdfWithInfo(shared, salt, HKDF_INFO_DROP_V1, 32));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: b64uDecodeStrict(kv.envelope.iv) },
    aesKey,
    expectedPlaintext(kv),
  );
  check(b64uEncode(new Uint8Array(ct)) === kv.envelope.ciphertext, 'key-schedule Mode A: HKDF+GCM бит-в-бит');
}

// --- fresh-roundtrips обоих режимов через векторный формат ключей ---
for (const v of okVectors.filter((x) => x.envelope.mode === 'x25519' && x.recipient_pubkey !== undefined)) {
  const { envelope } = await packDropAsym(expectedPlaintext(v), b64uDecodeStrict(v.recipient_pubkey));
  const pt = await unpackDropAsym(envelope, b64uDecodeStrict(v.recipient_privkey));
  check(eqBytes(new Uint8Array(pt), expectedPlaintext(v)), `fresh Mode A roundtrip (${v.name})`);
}
for (const v of okVectors.filter((x) => x.envelope.mode === 'sym' && x.plaintext_utf8 !== undefined)) {
  const { envelope, symKey } = await packDropSym(expectedPlaintext(v));
  const pt = await unpackDropSym(envelope, symKey);
  check(eqBytes(new Uint8Array(pt), expectedPlaintext(v)), `fresh Mode B roundtrip (${v.name})`);
}

// --- fingerprint-пины ---
for (const pin of file.fingerprint_vectors ?? []) {
  const fp = await fingerprintPubKey(b64uDecodeStrict(pin.pubkey_b64u));
  check(fp === pin.fingerprint && fp.length === 16, `fingerprint-пин ${fp}`);
}

console.log(failed === 0
  ? `ИТОГ: ВСЕ ПРОВЕРКИ PASS (${file.vectors.length} векторов + пины) — бит-совместимость`
  : `ИТОГ: ПРОВАЛЕНО ${failed}`);

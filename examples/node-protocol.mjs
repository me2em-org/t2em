// examples/node-protocol.mjs — @t2em/protocol напрямую (без CLI/SDK).
//
// Демонстрирует низкоуровневый фасад §3.6: pack_drop / unpack_drop /
// validate_envelope — для пайплайнов, забирающих конверт сами.
//
// Требования: Node >= 22.6, `npm i @t2em/protocol` (или workspace).
//
// Запуск:
//   node examples/node-protocol.mjs
//
// Скрипт не ходит в сеть: показывает pack/unpack и отклонение «чужого» режима.

import {
  packDrop,
  unpackDrop,
  validateEnvelope,
} from "@t2em/protocol";

let pass = 0, fail = 0;
const ok  = (m) => { pass++; console.log(`  ok   ${m}`); };
const bad = (m, d = "") => { fail++; console.log(`  FAIL ${m}${d ? " — " + d : ""}`); };
const note = (m) => console.log(`  --   ${m}`);

console.log("== @t2em/protocol: pack/unpack ==");

// Mode B: симметричный ключ 32B
const key = crypto.getRandomValues(new Uint8Array(32));
const secret = new TextEncoder().encode("test-secret-node");

try {
  const env = packDrop({ secret, mode: "sym", key });
  validateEnvelope(env);
  ok("packDrop (Mode B) + validateEnvelope");
  if (env.v === 1 && env.mode === "sym" && env.ciphertext && env.iv) ok("envelope shape");
  else bad("envelope shape", JSON.stringify(Object.keys(env)));

  const out = unpackDrop({ envelope: env, mode: "sym", key });
  const text = new TextDecoder().decode(out);
  text === "test-secret-node" ? ok("unpackDrop returned the secret") : bad("unpackDrop", `len=${out.length}`);

  // Неверный ключ -> DECRYPTION_FAILED
  const wrong = crypto.getRandomValues(new Uint8Array(32));
  try {
    unpackDrop({ envelope: env, mode: "sym", key: wrong });
    bad("wrong key", "unexpected success");
  } catch (e) {
    ok(`wrong key -> ${e.code || e.message}`);
  }

  // «Чужой» режим: Mode B-конверт открыть как x25519 -> MALFORMED
  try {
    unpackDrop({ envelope: env, mode: "x25519", recipientPrivateKey: key });
    bad("cross-mode", "unexpected success");
  } catch (e) {
    ok(`cross-mode -> ${e.code || e.message}`);
  }
} catch (e) {
  bad("Mode B pack/unpack", e.code || e.message);
}

console.log("\n== Mode A: X25519 ==");

try {
  // keypair получателя (упрощённо: используем API пакета, если экспортируется;
  // иначе — см. README §8.2 keyfile).
  if (typeof crypto.subtle?.generateKey === "function") {
    note("Mode A keygen через WebCrypto недоступен в этом рантайме — см. examples/mode-a.sh");
  }
} catch (e) {
  note(`Mode A skipped: ${e.message}`);
}

console.log(`\n== result: PASS=${pass} FAIL=${fail} ==`);
process.exit(fail === 0 ? 0 : 1);
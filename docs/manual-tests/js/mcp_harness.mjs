#!/usr/bin/env node
// MCP stdio-харнесс (секции F1–F11, I3, I15–I17 из MANUAL_TESTS.md).
// Запуск из корня репо после `pnpm -r build`:
//   node docs/manual-tests/js/mcp_harness.mjs
// Поднимает packages/mcp-server/dist/main.js, гоняет JSON-RPC по stdio,
// создаёт/читает live-drop'ы на t2em.com (удаляет после теста).
import { spawn, execSync } from 'node:child_process';
import { readFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const SERVER = `${ROOT}packages/mcp-server/dist/main.js`;
const CLI = `${ROOT}packages/cli/dist/main.js`;

// keyfile для I16/I17: готовим сами (0600), если ещё нет
const KD = '/tmp/t2em-acc';
mkdirSync(KD, { recursive: true });
const KEYFILE = `${KD}/agent.key`;
if (!existsSync(KEYFILE)) execSync(`node "${CLI}" keygen --out "${KEYFILE}"`);
const SPLICED = `${KD}/spliced.key`;
if (!existsSync(SPLICED)) {
  const kf = JSON.parse(readFileSync(KEYFILE, 'utf8'));
  kf.fingerprint = '0'.repeat(16);
  writeFileSync(SPLICED, JSON.stringify(kf), { mode: 0o600 });
}

const child = spawn('node', [SERVER], { stdio: ['pipe', 'pipe', 'pipe'] });

let rawErr = '';
let buf = '';
const pending = new Map();
let nextId = 1;
child.stdout.on('data', (d) => {
  buf += d;
  let i;
  while ((i = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, i).trim();
    buf = buf.slice(i + 1);
    if (!line) continue;
    try {
      const msg = JSON.parse(line);
      if (msg.id != null && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
      }
    } catch { /* ignore non-JSON */ }
  }
});
child.stderr.on('data', (d) => { rawErr += d; });

const request = (method, params) => new Promise((res) => {
  const id = nextId++;
  pending.set(id, res);
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
});
const notify = (method, params) =>
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
const textOf = (r) => (r?.result?.content ?? []).map((c) => c.text ?? '').join('\n');
const isError = (r) => r?.result?.isError === true;
const call = async (name, args) => request('tools/call', { name, arguments: args });
const jparse = (t) => { try { return JSON.parse(t); } catch { return {}; } };
const handleOf = (t) => jparse(t).secret_handle ?? (t.match(/sec_[0-9a-f-]{36}/i) ?? [])[0];
const dropDelete = async (u, token) => {
  const id = u?.split('/s/')[1]?.split('#')[0];
  if (id && token) await fetch(`https://t2em.com/api/v1/drop/${id}`, {
    method: 'DELETE', headers: { 'x-delete-token': token },
  }).catch(() => {});
};

let PASS = 0;
const FAIL = [];
const ok = (id, label = '') => { PASS++; console.log(`PASS ${id} ${label}`); };
const bad = (id, detail = '') => { FAIL.push(id); console.log(`FAIL ${id}: ${detail}`); };
const rand = () => Math.random().toString(36).slice(2, 10);
const SECRET = 'mcp-live-' + rand();

// init
const init = await request('initialize', {
  protocolVersion: '2024-11-05',
  capabilities: {},
  clientInfo: { name: 'acc-harness', version: '1.0.0' },
});
init.result?.serverInfo?.name ? ok('F0-init', init.result.serverInfo.name) : bad('F0-init', JSON.stringify(init).slice(0, 120));
notify('notifications/initialized', {});

// F1: ровно 6 тулов
const tl = await request('tools/list', {});
const names = (tl.result?.tools ?? []).map((t) => t.name).sort();
const expect = ['t2em_http_request', 't2em_keygen', 't2em_list_secrets', 't2em_pull', 't2em_push', 't2em_wipe_secret'];
JSON.stringify(names) === JSON.stringify(expect) ? ok('F1-tools', names.join(',')) : bad('F1-tools', names.join(','));

// F2 + I3: keygen → key_id 16 символов, приватник в vault
const kg = await call('t2em_keygen', {});
const kgj = jparse(textOf(kg));
!isError(kg) && kgj.key_id?.length === 16 ? ok('F2/I3-keygen-16fp', kgj.key_id) : bad('F2/I3-keygen-16fp', textOf(kg).slice(0, 120));
const KG_PUB = kgj.public_key;

// F3: push Mode B
const sec = SECRET;
const pr = await call('t2em_push', { secret: sec, ttl: 300 });
const pj = jparse(textOf(pr));
(!isError(pr) && pj.url?.startsWith('https://t2em.com/s/') && pj.url.includes('#') && pj.delete_token && pj.mode === 'sym' && pj.expires_in === 300)
  ? ok('F3-push', `mode=${pj.mode} expires_in=${pj.expires_in}`) : bad('F3-push', textOf(pr).slice(0, 150));

// F4: pull → только secret_handle
const pl = await call('t2em_pull', { url: pj.url });
const plText = textOf(pl);
const handle = handleOf(plText);
(!isError(pl) && handle && !plText.includes(sec)) ? ok('F4-pull-handle', handle) : bad('F4-pull-handle', plText.slice(0, 150));

// F5: list_secrets — только хэндлы
const ls = await call('t2em_list_secrets', {});
const lsText = textOf(ls);
(!isError(ls) && lsText.includes(handle) && !lsText.includes(sec)) ? ok('F5-list-handles') : bad('F5-list-handles', lsText.slice(0, 150));

// F6: http_request с подстановкой {{handle}} (postman-echo)
let f6ok = false, f6skipped = false;
try {
  const hr = await call('t2em_http_request', {
    url: 'https://postman-echo.com/post', method: 'POST',
    body: `Bearer {{${handle}}}`,
  });
  const t = textOf(hr);
  if (/network|ENOTFOUND|ECONNREFUSED|fetch/i.test(t)) f6skipped = true;
  else { f6ok = !isError(hr) && t.includes(sec); f6ok ? ok('F6-http-subst') : bad('F6-http-subst', t.slice(0, 200)); }
} catch { f6skipped = true; }
if (f6skipped) console.log('SKIP F6 (postman-echo недоступен) — остаётся в ручном списке');

// F7-F9: SSRF-негативы
const n1 = await call('t2em_http_request', { url: 'http://example.com/', method: 'GET' });
isError(n1) && textOf(n1).includes('only https') ? ok('F7-ssrf-http') : bad('F7-ssrf-http', textOf(n1).slice(0, 150));
const n2 = await call('t2em_http_request', { url: 'https://169.254.169.254/latest/meta-data/', method: 'GET' });
isError(n2) && textOf(n2).includes('denied range') ? ok('F8-ssrf-metadata') : bad('F8-ssrf-metadata', textOf(n2).slice(0, 150));
const n3 = await call('t2em_http_request', { url: 'https://user:pw@example.com/', method: 'GET' });
isError(n3) && textOf(n3).includes('credentials') ? ok('F9-ssrf-creds') : bad('F9-ssrf-creds', textOf(n3).slice(0, 150));

// F10: wipe → unknown handle
const wp = await call('t2em_wipe_secret', { secret_handle: handle });
!isError(wp) && textOf(wp).includes('true') ? ok('F10a-wipe') : bad('F10a-wipe', textOf(wp).slice(0, 150));
const hr2 = await call('t2em_http_request', { url: 'https://postman-echo.com/post', method: 'POST', body: `Bearer {{${handle}}}` });
isError(hr2) ? ok('F10b-unknown-handle') : bad('F10b-unknown-handle', textOf(hr2).slice(0, 100));

// I15: pull sym-url с Mode A keyfile_path → ошибка таксономии (fresh drop)
const p15s = await call('t2em_push', { secret: 'mcp-i15-' + rand(), ttl: 300 });
const p15j = jparse(textOf(p15s));
const p15 = await call('t2em_pull', { url: p15j.url, keyfile_path: KEYFILE });
isError(p15) && textOf(p15).includes("'sym'") && textOf(p15).includes('Mode A keyfile')
  ? ok('I15-sym-with-keyfile') : bad('I15-sym-with-keyfile', textOf(p15).slice(0, 150));
await dropDelete(p15j.url, p15j.delete_token);

// I16: Mode A через keyfile_path (ключ НЕ остаётся в vault).
// recipient_pubkey берётся ИЗ keyfile (контракт I16), ключ читается с диска.
const KF = JSON.parse(readFileSync(KEYFILE, 'utf8'));
const KF_PUB = KF.publicKey ?? KF.public_key;
const lsBefore = textOf(await call('t2em_list_secrets', {}));
const privBefore = (lsBefore.match(/"kind":\s*"privkey"/g) ?? []).length;
const pa = await call('t2em_push', { secret: 'mcp-a-' + rand(), recipient_pubkey: KF_PUB, ttl: 300 });
const paj = jparse(textOf(pa));
(!isError(pa) && paj.url && !paj.url.includes('#')) ? ok('I16a-push-modea') : bad('I16a-push-modea', textOf(pa).slice(0, 150));
const plA = await call('t2em_pull', { url: paj.url, keyfile_path: KEYFILE });
const hA = handleOf(textOf(plA));
(!isError(plA) && hA) ? ok('I16b-pull-keyfile-path', hA) : bad('I16b-pull-keyfile-path', textOf(plA).slice(0, 150));
const lsAfter = textOf(await call('t2em_list_secrets', {}));
const privAfter = (lsAfter.match(/"kind":\s*"privkey"/g) ?? []).length;
lsAfter.includes(hA ?? '§') && privAfter === privBefore
  ? ok('I16c-key-not-in-vault') : bad('I16c-key-not-in-vault', `privkey handles: ${privBefore} -> ${privAfter}`);

// I17: keyfile со сплайснутым fingerprint → MALFORMED (fresh Mode A drop)
const p17s = await call('t2em_push', { secret: 'mcp-i17-' + rand(), recipient_pubkey: KF_PUB, ttl: 300 });
const p17j = jparse(textOf(p17s));
const p17 = await call('t2em_pull', { url: p17j.url, keyfile_path: SPLICED });
isError(p17) && textOf(p17).includes('fingerprint mismatch') && textOf(p17).toUpperCase().includes('MALFORMED')
  ? ok('I17-spliced-keyfile') : bad('I17-spliced-keyfile', textOf(p17).slice(0, 150));
await dropDelete(p17j.url, p17j.delete_token);

// cleanup: удалить созданные drop'ы
await dropDelete(pj.url, pj.delete_token);
await dropDelete(paj.url, paj.delete_token);

// F11: zero-logging — секрет не появляется в stderr-диагностике сервера
// и в результатах push/pull (эхо-тело http_request — by design возвращает
// ответ внешнему серверу, это результат тулзы, а не лог).
const leaked = rawErr.includes(sec) || rawErr.includes('mcp-a-') || rawErr.includes('mcp-i15-') || rawErr.includes('mcp-i17-');
!leaked ? ok('F11-zero-logging') : bad('F11-zero-logging', 'secret found in stderr logs');

child.kill();
console.log(`=== PASS=${PASS} FAIL=${FAIL.length} ===`);
if (FAIL.length) console.log('failed:', FAIL.join(' '));
process.exit(FAIL.length ? 1 : 0);

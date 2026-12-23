/**
 * Sender M1 smoke test — drives the REAL stack: wrangler dev
 * (workerd + SQLite Durable Object) with two independent Node
 * WebSocket clients speaking the sender protocol end-to-end.
 *
 * Covers the M1 acceptance criteria (Sender ТЗ §8):
 *   - room creation via POST /sender/api/create;
 *   - signed hello join for two devices + welcome/history/SAS;
 *   - live paste: envelope from A appears at both A and B, B decrypts;
 *   - negative path: upgrade to a never-created code is refused.
 *
 * Plaintext-in-storage is asserted OUTSIDE this script by grepping the
 * wrangler state dir (see the runner).
 */
import { Identity } from '@me2em/core';
import { b64uEncode, joinMessagePayload } from '@t2em/protocol';
import { RoomCrypto } from '../dist/sender/roomcrypto.js';

const BASE = 'http://127.0.0.1:8787';
const SECRET = 'M1-SMOKE-SECRET-7f3b9c-x';

let failures = 0;
function assert(cond, label) {
  if (cond) {
    console.log(`PASS ${label}`);
  } else {
    failures += 1;
    console.error(`FAIL ${label}`);
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function waitFor(ws, pred, label, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      ws.removeEventListener('message', onMsg);
      reject(new Error(`timeout waiting for ${label}`));
    }, timeoutMs);
    const onMsg = (ev) => {
      let msg;
      try {
        msg = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      if (pred(msg)) {
        clearTimeout(timer);
        ws.removeEventListener('message', onMsg);
        resolve(msg);
      }
    };
    ws.addEventListener('message', onMsg);
  });
}

function send(ws, obj) {
  ws.send(JSON.stringify(obj));
}

async function makeDevice(seedByte, name, code) {
  const seed = new Uint8Array(64).map((_, i) => (seedByte * 17 + i * 3) % 256);
  const identity = await Identity.fromSeed(seed);
  const handle = await identity.deriveHandle('t2em-sender');
  const deviceId = handle.getId();
  const pubkey = b64uEncode(handle.getPublicKey());
  return { name, handle, deviceId, pubkey, crypto: new RoomCrypto(handle, deviceId, code) };
}

async function connect(code, dev) {
  const ws = new WebSocket(`ws://127.0.0.1:8787/sender/ws?room=${code}`);
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true });
    ws.addEventListener('error', () => reject(new Error('ws connect failed')), { once: true });
  });
  const ts = Date.now();
  const sig = await dev.handle.sign(joinMessagePayload(code, dev.deviceId, ts));
  send(ws, { type: 'hello', deviceId: dev.deviceId, pubkey: dev.pubkey, name: dev.name, ts, sig: b64uEncode(sig) });
  return ws;
}

async function waitServerReady() {
  for (let i = 0; i < 60; i++) {
    try {
      const res = await fetch(`${BASE}/healthz`);
      if (res.ok) return true;
    } catch {
      // not up yet
    }
    await sleep(500);
  }
  return false;
}

// ---- run -----------------------------------------------------------------

if (!(await waitServerReady())) {
  console.error('FAIL wrangler dev did not come up on', BASE);
  process.exit(1);
}
console.log('PASS relay is up');

// 1. create a room
const createRes = await fetch(`${BASE}/sender/api/create`, { method: 'POST' });
assert(createRes.status === 201, `create returns 201 (got ${createRes.status})`);
const { code, url } = await createRes.json();
assert(typeof code === 'string' && code.length === 6, 'create returns a 6-char code');
assert(url.endsWith(`/sender/${code}`), 'create returns the room URL');
console.log(`room: ${code}`);

// 2. negative path — a never-created code must not open a socket
{
  const ws = new WebSocket(`ws://127.0.0.1:8787/sender/ws?room=ZZZZ99`);
  const outcome = await new Promise((resolve) => {
    ws.addEventListener('open', () => resolve('opened'), { once: true });
    ws.addEventListener('error', () => resolve('refused'), { once: true });
    ws.addEventListener('close', () => resolve('refused'), { once: true });
  });
  assert(outcome === 'refused', 'unknown room code refuses the WS upgrade (anti-enumeration)');
}

// 3. two devices join
const A = await makeDevice(11, 'Smoke A', code);
const B = await makeDevice(22, 'Smoke B', code);
await A.crypto.ensurePeers([A, B]); // self is a no-op
await B.crypto.ensurePeers([A, B]);

const wsA = await connect(code, A);
const welcomeA = await waitFor(wsA, (m) => m.type === 'welcome', 'welcome A');
assert(welcomeA.members.length === 1, 'A joins alone (members=1)');
assert(welcomeA.you === A.deviceId, 'welcome echoes the device id');
assert(/^[0-9A-F]{4}-[0-9A-F]{4}$/.test(welcomeA.sas), 'welcome carries a SAS fingerprint');

const wsB = await connect(code, B);
const welcomeB = await waitFor(wsB, (m) => m.type === 'welcome', 'welcome B');
assert(welcomeB.members.length === 2, 'B sees both members');
assert(welcomeB.sas !== welcomeA.sas, 'SAS changes with membership');

const joinedAtA = await waitFor(wsA, (m) => m.type === 'member_joined', 'member_joined at A');
assert(joinedAtA.member.deviceId === B.deviceId, 'A observes B joining');

// 4. live paste: A sends, BOTH receive, B decrypts.
// Listeners are attached BEFORE the send — undici dispatches frames
// synchronously; a late listener would silently drop the message.
const envelope = await A.crypto.buildEnvelope(SECRET, [...welcomeB.members]);
const pasteAtA = waitFor(wsA, (m) => m.type === 'paste', 'paste echo at A');
const pasteAtB = waitFor(wsB, (m) => m.type === 'paste', 'paste at B');
send(wsA, { type: 'paste', envelope });

const aEcho = await pasteAtA;
const bPaste = await pasteAtB;
assert(aEcho.seq === bPaste.seq && aEcho.seq === 1, 'relay assigns the same seq to everyone');
const openedB = await B.crypto.openEnvelope(bPaste.envelope);
assert(openedB === SECRET, 'B decrypts the live paste');

// 5. second paste from B (round-trip the other direction)
await B.crypto.ensurePeers(welcomeB.members);
const env2 = await B.crypto.buildEnvelope(`${SECRET}-rev`, welcomeB.members);
const paste2AtA = waitFor(wsA, (m) => m.type === 'paste' && m.seq === 2, 'paste at A (rev)');
send(wsB, { type: 'paste', envelope: env2 });
const paste2 = await paste2AtA;
const openedA = await A.crypto.openEnvelope(paste2.envelope);
assert(openedA === `${SECRET}-rev`, 'A decrypts the reverse paste');

// 6. history replay for a reconnecting client (catch-up after seq)
wsB.close();
await sleep(300);
const wsB2 = await connect(code, B);
const welcomeB2 = waitFor(wsB2, (m) => m.type === 'welcome', 'reconnect welcome B');
const hist = waitFor(wsB2, (m) => m.type === 'history', 'history replay');
const welcomeB2Msg = await welcomeB2;
assert(welcomeB2Msg.members.length === 2, 'reconnect still sees both members');
const histMsg = await hist;
assert(histMsg.items.length === 2 && histMsg.items[0].seq === 1, 'reconnect replays the 2 stored entries');
const openedHist = await B.crypto.openEnvelope(histMsg.items[0].envelope);
assert(openedHist === SECRET, 'replayed history decrypts');

wsA.close();
wsB2.close();

console.log(failures === 0 ? 'SMOKE OK — all checks passed' : `SMOKE FAILED — ${failures} failure(s)`);
process.exit(failures === 0 ? 0 : 1);

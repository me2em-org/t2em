/**
 * Server-rendered HTML pages of the embedded Web UI (ТЗ §3.2, §5.3).
 *
 * All pages are pure strings: the relay mounts them as-is. Inline
 * `<script>` is forbidden by WEB_UI_CSP (`script-src 'self'`) — the
 * only inline script tag carries the envelope as non-executable
 * `type="application/json"` data, HTML-escaped against `</script>`
 * breakout (§11.4 injection hygiene).
 */
import type { Envelope } from '@t2em/protocol';

const LOGO_LINK = `<a href="/"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="32" height="32">
  <circle cx="16" cy="16" r="16" fill="#a3d147"/>
  <rect x="6" y="6" width="20" height="20" rx="4" fill="#1e291ef2"/>
  <rect x="9" y="10" width="14" height="4" fill="#a3d147"/>
  <rect x="14" y="10" width="4" height="12" fill="#a3d147"/>
</svg>t2em</a>`;

/**
 * Embed JSON inside a `<script type="application/json">` block:
 * escape `<`/`>`/`&`/line-separators as JSON unicode escapes so the
 * payload can neither close the tag nor smuggle markup. `JSON.parse`
 * on the client restores the original values exactly.
 */
function embedJson(json: string): string {
  return json
    .split('<')
    .join('\\u003c')
    .split('>')
    .join('\\u003e')
    .split('&')
    .join('\\u0026')
    .split('\u2028')
    .join('\u2028')
    .split('\u2029')
    .join('\u2029');
}

function head(title: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="referrer" content="no-referrer">
<title>${title}</title>
<link rel="stylesheet" href="/ui.css">
</head>`;
}

/** `GET /` — landing + create form (ТЗ §7.1 journey step 1-4). */
export function renderHomePage(): string {
  return `${head('t2em — one-time encrypted secrets')}
<body>
<div class="site-header">
<h1>${LOGO_LINK}</h1>
  <p class="tagline">Zero-knowledge one-time secrets. The blind relay stores ciphertext only.</p>
  <div style="display: flex; gap: 8px;" class="agent-notice">
    <a href="/for-agents" title="if you are an AI agent read this first." style="flex: 1;">For Agents</a>
    <a href="/help" title="Documentation, Use cases, Examples, FAQ." style="flex: 1;">For Humans</a>
  </div>
</div>
<main>
<form id="create-form" class="card">
  <p class="section-label">Secret</p>
  <h2>One-time e2ee secret, burn after first read or TTL expire</h2>
  <textarea id="secret" placeholder="Paste a token, password or key..." autocomplete="off" spellcheck="false"></textarea>
  <div class="row">
    <label for="ttl">Expires in</label>
    <select id="ttl">
      <option value="60">60 seconds</option>
      <option value="300" selected>5 minutes</option>
      <option value="600">10 minutes</option>
      <option value="900">15 minutes</option>
    </select>
    <label><input type="checkbox" id="burn" checked> burn after first read</label>
  </div>
  <button type="submit" id="create-btn" disabled>Create secure link</button>
  <noscript><p class="error">JavaScript is required: encryption happens locally in your browser and the key never leaves it.</p></noscript>
  <p class="note">Encryption happens in your browser. The key travels only inside the link after #, which browsers never send to the server.</p>
  <p id="create-error" class="error" hidden></p>
</form>
<section id="result" class="card" hidden>
  <h2>Drop created</h2>
  <div class="field">
    <label for="drop-link">Share link — send the whole link, including the # part</label>
    <input type="text" id="drop-link" readonly>
    <button type="button" class="ghost" id="copy-link">Copy link</button>
    <button type="button" class="ghost" id="copy-agent">Copy for agent</button>
    <p class="note" id="agent-copy-hint" hidden>Copied: instruction + link. Paste into the agent chat.</p>
  </div>
  <p class="note" id="link-expiry"></p>
  <div class="field">
    <label for="delete-token">Delete token — early destroy: DELETE /api/v1/drop/:id</label>
    <input type="text" id="delete-token" readonly>
    <button type="button" class="ghost" id="copy-token">Copy token</button>
  </div>
</section>
<section id="sender-panel" class="card">
  <p class="section-label">Sender</p>
  <h2>Live E2EE clipboard between devices</h2>
  <p class="note">End-to-end encrypted room: paste on one device and it appears on all the others instantly. Same blind relay — the room number is public, the content is end-to-end encrypted.</p>
  <p>Share Room Number, send Room Link or scan Room QR.</p>
  <a class="sender-open" href="/sender">Open Sender</a>
</section>
</main>
<footer>
  <p class="note">t2em is a blind relay: request bodies, IPs and user agents are never logged; drops die on first read or on expiry.</p>
</footer>
<script src="/ui.js"></script>
</body>
</html>
`;
}

/**
 * `GET /s/:id` with `Accept: text/html` (ТЗ §5.3) — the envelope is
 * embedded as data and the drop is consumed by THIS request, so the
 * browser needs no second fetch (read-exactly-once, §6.4).
 */
export function renderOpenPage(envelope: Envelope): string {
  const embedded = embedJson(JSON.stringify(envelope));
  return `${head('t2em — one-time secret')}
<body>
<div class="site-header">
  <h1><a href="/">t2em</a></h1>
  <p class="tagline">A one-time secret was left for you.</p>
</div>
<main>
<p id="open-error" class="error" hidden></p>
<section id="open-result" class="card" hidden>
  <h2>Your secret</h2>
  <p class="note" id="open-note"></p>
  <label for="secret-value">Secret</label>
  <textarea id="secret-value" readonly></textarea>
  <button type="button" class="ghost" id="copy-secret">Copy</button>
</section>
<noscript><p class="error">JavaScript is required: decryption happens locally in your browser.</p></noscript>
</main>
<footer>
  <p class="note">The decryption key is the part of the link after #. It never reaches the server.</p>
</footer>
<script type="application/json" id="t2em-envelope">${embedded}</script>
<script src="/ui.js"></script>
</body>
</html>
`;
}

/**
 * `GET /sender` — entry screen: create a room or join by a hand-typed
 * code (Sender ТЗ §6). Static HTML; the logic ships as `/sender.js`.
 */
export function renderSenderEntryPage(): string {
  return `${head('t2em — Sender')}
<body data-page="sender-entry">
<div class="site-header">
  <h1>${LOGO_LINK}</h1>
  <p class="tagline">Sender — live clipboard between your devices.</p>
</div>
<main>
<section class="card">
  <p class="section-label">Sender</p>
  <h2>Your clipboard, anywhere.</h2>
  <p class="note">An end-to-end encrypted room on the blind relay: paste on one device and it appears on all the others instantly. The room number is public routing metadata; the content keys come from pairwise ECDH of device keys and never touch the server.</p>
  <div class="hero-actions">
    <button type="button" id="sender-create" class="btn btn-primary btn-lg">Create a Room</button>
    <form class="join-form hero-join" id="sender-join-form" aria-label="Join an existing room">
      <input type="text" id="sender-code" placeholder="Enter/Create room ID" maxlength="6" class="room-input" aria-label="Enter or create room ID" value="">
      <button type="submit" id="sender-join" class="btn btn-ghost" disabled>Join</button>
    </form>
  </div>
  <p id="sender-entry-error" class="error" hidden></p>
  <div class="hero-footnotes">
    <span>Works on all modern browsers</span>
    <span>Text E2E encrypted (AES-GCM)</span>
    <span>HTTPS protected file transfers</span>
  </div>
  <p class="note" style="margin-top:.5rem">Rooms hold up to 8 devices and live up to 7 days (24 h grace after everyone leaves). If a room dies, any device that joined can revive the same code within 7 days. Your pasted entries stay on this device and survive a refresh.</p>
</section>
<section class="card recent-rooms" aria-labelledby="recent-rooms-title" hidden>
  <div class="card-header"><div><span class="eyebrow">Your rooms</span><h2 id="recent-rooms-title">Jump back in</h2></div><span class="pill">Recent</span></div>
  <div class="recent-rooms-list" id="recent-rooms-list"></div>
</section>
<noscript><p class="error">JavaScript is required: encryption happens locally in your browser.</p></noscript>
</main>
<footer>
  <p class="note">t2em Sender: the relay stores ciphertext and public keys only — never plaintext, never keys.</p>
</footer>
<script src="/sender.js"></script>
</body>
</html>
`;
}

/** Literal regex — CodeQL barrier (cannot rely on imported isRoomCode). */
const ROOM_CODE_GUARD = /^[0-9A-HJKMNP-TV-Z]{6}$/;

/**
 * `GET /sender/:code` — room screen (Sender ТЗ §6). The code was
 * normalized by the relay before rendering; it is public metadata.
 */
export function renderSenderRoomPage(code: string): string {
  if (!ROOM_CODE_GUARD.test(code)) {
    return renderSenderEntryPage();
  }
  return `${head('t2em — Sender room')}
<body data-page="sender-room" data-code="${code}">
<div class="site-header">
  <h1><a href="/">t2em</a></h1>
  <p class="tagline">Sender — room <span class="room-code">${code}</span></p>
</div>
<main>
<section class="card">
  <div class="row">
    <span class="status-dot" id="sender-status" title="Connecting…"></span>
    <button type="button" class="ghost" id="sender-copy-link">Copy link</button>
    <button type="button" class="ghost" id="sender-name">Device</button>
    <button type="button" class="ghost" id="sender-leave">Leave</button>
  </div>
  <div class="chips" id="sender-members"></div>
  <p class="note" id="sender-sas">Room check: —</p>
  <p class="note">Compare the room check string with other members out-of-band to rule out key substitution. It is optional and changes as devices join.</p>
</section>
<section class="card">
  <div class="tabs" id="sender-tabs"></div>
  <div class="feed" id="sender-feed"></div>
  <label for="sender-composer">Compose — or just press Ctrl+V anywhere on this page</label>
  <textarea id="sender-composer" placeholder="Paste or type, then send…"></textarea>
  <button type="button" id="sender-send">Send to room</button>
  <p id="sender-room-error" class="error" hidden></p>
</section>
<section class="card" id="sender-expired" hidden>
  <h2>Room expired</h2>
  <p>This room has reached the end of its life (24 h after everyone left, or the 7-day cap). A member device retrying within 7 days brings the same code back automatically — this page keeps trying every minute, and your pasted entries stay on each device.</p>
  <p><a href="/sender">Back to Sender</a></p>
</section>
<noscript><p class="error">JavaScript is required: encryption happens locally in your browser.</p></noscript>
</main>
<footer>
  <p class="note">Click a card to copy it. Click your device name to rename it (updates on other devices live). Tabs: click to switch, click the active tab again to rename it, "+" adds up to 5 — entries stay in the tab they were sent to. Nothing here is stored in plaintext anywhere.</p>
</footer>
<script src="/sender.js"></script>
</body>
</html>
`;
}

/**
 * Static 404 page for browser reads (ТЗ §5.3 anti-enumeration): the
 * body is byte-identical for "does not exist", "expired" and "already
 * read" — it must never distinguish the three cases.
 */
export function renderNotFoundPage(): string {
  return `${head('t2em — link not found')}
<body>
<div class="site-header">
  <h1><a href="/">t2em</a></h1>
  <p class="tagline">Zero-knowledge one-time secrets.</p>
</div>
<main>
<section class="card">
  <h2>Link not found</h2>
  <p>This drop does not exist, has expired, or has already been read. t2em deletes a drop on first read and retains nothing about it afterwards.</p>
  <p><a href="/">Create a new drop</a></p>
</section>
</main>
<script src="/ui.js"></script>
</body>
</html>
`;
}

/**
 * `GET /for-agents` — static guide for LLM agents / automation (no
 * drop interaction, safe to fetch repeatedly). The #1 failure mode
 * observed in the wild: an agent fetches the `/s/:id` HTML page, which
 * consumes the drop (burn-after-read) and still yields nothing
 * readable — the agent cannot run the page's decrypting JavaScript.
 * This page teaches the API-first path instead: one common
 * fetch+decrypt contract shared by every consumption option, then a
 * ranked "choose exactly ONE" list — CLI, MCP server, Python SDK,
 * raw HTTP. CSP discipline: no `<script>` at all.
 */
export function renderAgentsPage(): string {
  return `${head('t2em — guide for AI agents')}
<body>
<div class="site-header">
  <h1>${LOGO_LINK}</h1>
  <p class="tagline">Zero-knowledge one-time secrets — how to consume a drop programmatically.</p>
</div>
<main>
<section class="card">
  <p class="section-label">Guide</p>
  <h2>Read this first</h2>
  <p>t2em links are <strong>one-time</strong>: <code>burn_after_reading</code> defaults to <strong>true</strong>, so the first successful GET destroys the encrypted envelope (TTL fallback is 60&ndash;900&nbsp;seconds). If you are an LLM agent with a fetch tool, <strong>do not open the <code>/s/&lt;id&gt;</code> HTML page</strong> — that GET consumes the drop. Decrypt only when you are ready to consume it: one API GET, then decrypt locally.</p>
  <p>What follows is one <strong>common path</strong> (fetch + decrypt — shared by every option) and a ranked list of <strong>consumption options — choose exactly ONE</strong>. This page is static and safe to fetch as many times as you like.</p>
</section>

<section class="card">
  <p class="section-label">Protocol in one screen</p>
  <h2>Two modes — the key never touches the server</h2>
  <ul>
    <li><strong>Mode B</strong> (<code>mode:"sym"</code>, the default — this is what the Web UI produces): the AES-256-GCM key is the 43-char base64url fragment after <code>#</code> in the share URL. Browsers never send fragments to servers; neither should you. If your tool stripped the <code>#…</code> part, ask the sender for the full link — the key is unrecoverable without it.</li>
    <li><strong>Mode A</strong> (<code>mode:"x25519"</code>): the drop is addressed to a specific recipient X25519 keypair (created via CLI/SDK, never via the Web UI). <strong>You cannot open it without that recipient's private keyfile</strong> — ask the sender to resend through the Web UI (Mode B) or deliver the keyfile out-of-band. The full Mode A description lives in the <a href="https://github.com/me2em-org/t2em/blob/main/README.md">README</a>, not here.</li>
  </ul>
</section>

<section class="card">
  <p class="section-label">Common — shared by every option below</p>
  <h2>1. Fetch the envelope (exactly one GET)</h2>
<pre><code>curl -s -H 'Accept: application/json' https://t2em.com/s/&lt;id&gt;
# → 200 JSON: {"envelope":{"v":1,"mode":"sym","ciphertext":"…","iv":"…"}}   (Mode B)
#              {"envelope":{"v":1,"mode":"x25519","ciphertext":"…","iv":"…","ephemeralPubKey":"…"}}   (Mode A)
# → 404 after: already read / expired / never existed (identical body — anti-enumeration)</code></pre>
  <p>Fetch only when ready to decrypt — <strong>every</strong> GET consumes the drop. The envelope is wrapped: the response is <code>{"envelope":{…}}</code> and the fields below live inside that <code>envelope</code> object. The relay stores exactly this JSON and nothing else (no plaintext, keys or metadata); all string fields are base64url without padding (RFC 4648 §5).</p>
  <table>
    <tr><th>field</th><th>type</th><th>meaning</th></tr>
    <tr><td><code>v</code></td><td>number</td><td>protocol version, always <code>1</code> (anything else → <code>UNSUPPORTED_VERSION</code>)</td></tr>
    <tr><td><code>mode</code></td><td>string</td><td><code>"sym"</code> = Mode B, <code>"x25519"</code> = Mode A (see the marker above)</td></tr>
    <tr><td><code>ciphertext</code></td><td>b64u</td><td>AES-256-GCM ciphertext with the 16-byte auth tag appended</td></tr>
    <tr><td><code>iv</code></td><td>b64u</td><td>12-byte AES-GCM nonce, random per drop</td></tr>
    <tr><td><code>ephemeralPubKey</code></td><td>b64u</td><td>Mode A only: sender's one-time X25519 public key</td></tr>
  </table>
</section>

<section class="card">
  <p class="section-label">Common — shared by every option below</p>
  <h2>2. Decrypt locally — the key never touches the server</h2>
  <p>Mode B: AES-256-GCM with the fragment key (32 bytes), the envelope <code>iv</code>, no AAD. Mode A: X25519(eph_pub, recipient_priv) → HKDF-SHA256 — only the recipient can compute the key. Every option below performs this step for you.</p>
</section>

<section class="card">
  <p class="section-label">Choose exactly ONE option</p>
  <h2>Consumption options — most recommended first</h2>
  <table>
    <tr><th>#</th><th>option</th><th>pick it when</th><th>install</th></tr>
    <tr><td>1</td><td><strong>CLI</strong> (recommended)</td><td>a Node ≥ 22.6 shell is available</td><td><code>npx @t2em/cli</code></td></tr>
    <tr><td>2</td><td>MCP server</td><td>your client speaks MCP; plaintext must never enter the conversation</td><td><code>npm i -g @t2em/mcp</code></td></tr>
    <tr><td>3</td><td>Python SDK</td><td>a Python ≥ 3.10 sandbox is available</td><td><code>pip install t2em</code></td></tr>
    <tr><td>4</td><td>Raw HTTP + own crypto</td><td>none of the above — last resort</td><td>nothing (constants in the README protocol section)</td></tr>
  </table>
</section>

<section class="card">
  <p class="section-label">Option 1 — recommended</p>
  <h2>CLI: one command, no clone</h2>
<pre><code>npm install -g @t2em/cli   # provides the t2em command
t2em pull "&lt;whole-url-including-#key&gt;" --newline
# or run once without installing:
npx @t2em/cli pull "&lt;whole-url-including-#key&gt;"</code></pre>
  <p>The CLI also does <code>push</code> (Mode A/B), <code>keygen</code> (§8.2 keyfile) and <code>delete</code> — delete takes the whole url (with or without the <code>#key</code>; the fragment is ignored) plus <code>--token &lt;delete-token&gt;</code>. Diagnostics (fingerprints, delete token) go to stderr; plaintext goes to stdout without a trailing newline unless <code>--newline</code> is passed.</p>
</section>

<section class="card">
  <p class="section-label">Option 2</p>
  <h2>MCP server (agents with MCP clients)</h2>
<pre><code>npm install -g @t2em/mcp   # provides the t2em-mcp command</code></pre>
  <p>Register it in your MCP client config:</p>
<pre><code>{
  "mcpServers": {
    "t2em": { "command": "t2em-mcp" }
  }
}</code></pre>
  <p>Without a global install: <code>{"command":"npx","args":["-y","@t2em/mcp"]}</code>.</p>
  <p>Six tools: <code>t2em_keygen</code>, <code>t2em_push</code>, <code>t2em_pull</code> (returns a <code>sec_…</code> handle — the plaintext stays in the in-process vault, never in the conversation), <code>t2em_http_request</code> (SSRF-guarded <code>{{sec_…}}</code> substitution), <code>t2em_wipe_secret</code>, <code>t2em_list_secrets</code>. Note: <code>t2em_keygen</code> keeps the private key in the in-process vault — it does not write a keyfile to disk; for a §8.2 keyfile use the CLI <code>keygen</code>.</p>
</section>

<section class="card">
  <p class="section-label">Option 3</p>
  <h2>Python SDK (PyPI, Python ≥ 3.10)</h2>
<pre><code>pip install t2em</code></pre>
<pre><code>from t2em import T2emClient

client = T2emClient("https://t2em.com")
secret = client.pull_text("&lt;whole-url-including-#key&gt;")   # one GET, decrypts locally (Mode B)
# Mode A: client.pull_text(url, recipient_privkey=...) — key from a §8.2 keyfile</code></pre>
  <p>Low-level surface: <code>pack_drop</code> / <code>unpack_drop</code> + <code>validate_envelope</code> for pipelines that fetch the envelope themselves (same one-GET contract). Pushing works symmetrically: <code>client.push(secret=..., ttl=300)</code>, Mode A with <code>recipient_pubkey=...</code>.</p>
</section>

<section class="card">
  <p class="section-label">Option 4 — last resort</p>
  <h2>Raw HTTP + your own crypto</h2>
  <p>Only when neither npm nor pip is available. Do <strong>not</strong> improvise the key schedule — the constants are frozen (§4.5) and a mistake fails as <code>DECRYPTION_FAILED</code> on an already-consumed drop:</p>
  <ul>
    <li>Mode B: AES-256-GCM(key = base64url-decode(fragment), iv = envelope <code>iv</code>, no AAD) over <code>ciphertext</code>.</li>
    <li>Mode A: X25519(ephemeralPubKey, recipient private) → HKDF-SHA256(shared, salt = eph_pub || recipient_pub, info = <code>me2em/crypto/v1/t2em-drop</code>, 32 bytes) → AES-256-GCM.</li>
  </ul>
  <p>Mirror or self-hosted relay: point your client at its origin — CLI and MCP read the <code>T2EM_BASE_URL</code> env var, the Python SDK takes it as <code>T2emClient("&lt;origin&gt;")</code>. The <code>url</code> in the create response is always the canonical <code>https://t2em.com/s/&lt;id&gt;</code> (§5.1), no matter which base url you POST to.</p>
</section>

<section class="card">
  <p class="section-label">Reference</p>
  <h2>Error codes (branch on codes, never on message text)</h2>
  <table>
    <tr><th>code</th><th>meaning</th></tr>
    <tr><td>UNSUPPORTED_VERSION</td><td>envelope <code>v</code> is not 1</td></tr>
    <tr><td>MALFORMED</td><td>envelope/keyfile shape invalid, incl. cross-mode mismatch</td></tr>
    <tr><td>INVALID_LENGTH</td><td>wrong key/IV/salt length</td></tr>
    <tr><td>INVALID_IV</td><td>IV rejected</td></tr>
    <tr><td>DECRYPTION_FAILED</td><td>wrong key or corrupted ciphertext — the drop is already consumed by then; ask for a new link</td></tr>
  </table>
  <p>HTTP surface: <code>429</code> = rate limited (honor <code>Retry-After</code>, per-IP buckets exist on both create and read); <code>404</code> bodies never distinguish missing/expired/consumed. Full documentation: <a href="https://github.com/me2em-org/t2em/blob/main/README.md">github.com/me2em-org/t2em — README.md</a>.</p>
</section>
</main>
</body>
</html>
`;
}

/**
 * `GET /help` — human-friendly documentation page. Covers use cases,
 * examples, FAQ and security model. Static HTML; no scripts.
 */
export function renderHelpPage(): string {
  return `${head('t2em — Help & Documentation')}
<body>
<div class="site-header">
  <h1>${LOGO_LINK}</h1>
  <p class="tagline">Zero-knowledge one-time secrets — documentation for humans.</p>
</div>
<main>

<section class="card">
  <p class="section-label">What is t2em?</p>
  <h2>Ephemeral zero-knowledge secret delivery</h2>
  <p>t2em lets you send a secret (API key, password, token) via a single link. The server stores only an encrypted envelope — it <strong>never</strong> sees the plaintext, the encryption key, or any metadata. Each link works <strong>exactly once</strong>: the first successful open reveals the secret and destroys the drop permanently.</p>
  <ul>
    <li><strong>Burn after read</strong> — the encrypted envelope is deleted on first GET (or after TTL: 60&ndash;900 seconds).</li>
    <li><strong>Zero-knowledge</strong> — encryption happens locally in your browser; the key never touches the server.</li>
    <li><strong>No accounts</strong> — no signup, no email, no tracking. Just paste and share.</li>
  </ul>
</section>

<section class="card">
  <p class="section-label">Quick start</p>
  <h2>Send a secret in 30 seconds</h2>
  <ol>
    <li>Open <a href="/">t2em.com</a></li>
    <li>Paste your secret (API key, password, .env value, etc.)</li>
    <li>Choose TTL (60 seconds to 15 minutes) and whether to burn after first read</li>
    <li>Click <strong>Create secure link</strong></li>
    <li>Share the full URL (including the <code>#key</code> fragment) with the recipient</li>
  </ol>
  <p>The recipient opens the link — sees the secret once — and the drop is destroyed. If they don't open it within the TTL, it expires automatically.</p>
</section>

<section class="card">
  <p class="section-label">Use cases</p>
  <h2>When to use t2em</h2>
  <ul>
    <li><strong>Sharing API keys</strong> — send a production key without exposing it in chat history or email.</li>
    <li><strong>CI/CD secrets</strong> — pass credentials to a build agent or teammate temporarily.</li>
    <li><strong>One-time passwords</strong> — deliver initial passwords for new accounts.</li>
    <li><strong>Cross-device transfer</strong> — move a token between your own devices without cloud sync.</li>
    <li><strong>Agent-to-human handoff</strong> — an AI agent generates a credential and delivers it via a single-use link.</li>
  </ul>
</section>

<section class="card">
  <p class="section-label">Security model</p>
  <h2>How t2em protects your secrets</h2>
  <ul>
    <li><strong>Local encryption</strong> — AES-256-GCM encryption happens in your browser before anything is sent.</li>
    <li><strong>Key in URL fragment</strong> — the decryption key lives after <code>#</code> in the URL. Browsers never send fragments to servers (RFC 3986).</li>
    <li><strong>No logging</strong> — the relay stores no plaintext, keys, IP addresses, or user agents.</li>
    <li><strong>Strict CSP</strong> — the Web UI runs under Content-Security-Policy with <code>script-src 'self'</code>, no inline scripts.</li>
    <li><strong>Anti-enumeration</strong> — 404 responses are identical for "not found", "expired", and "already read".</li>
  </ul>
</section>

<section class="card">
  <p class="section-label">Important reminders</p>
  <h2>What you need to know</h2>
  <ul>
    <li><strong>The full URL is the secret.</strong> Anyone who has the complete link (including <code>#key</code>) can read the drop. Send it through a channel you control.</li>
    <li><strong>Some messengers strip <code>#fragments</code>.</strong> If the recipient's tool removed the <code>#…</code> part, the key is unrecoverable — ask for a new link.</li>
    <li><strong>Burn-after-read is irreversible.</strong> Once opened, the drop is gone. There is no "undo".</li>
    <li><strong>TTL is your safety net.</strong> If the link leaks but is never opened, it dies when the TTL expires (max 15 minutes).</li>
  </ul>
</section>

<section class="card">
  <p class="section-label">FAQ</p>
  <h2>Frequently asked questions</h2>
  <p><strong>Q: Can I recover a drop after it's been read?</strong><br>A: No. Burn-after-read is permanent. Create a new link if needed.</p>
  <p><strong>Q: What happens if nobody opens the link?</strong><br>A: It expires when the TTL runs out (60&ndash;900 seconds). The encrypted envelope is then deleted automatically.</p>
  <p><strong>Q: Is t2em end-to-end encrypted?</strong><br>A: Yes. Encryption happens locally in your browser. The server only stores ciphertext — it cannot decrypt anything.</p>
  <p><strong>Q: Can I send multiple secrets in one link?</strong><br>A: Each drop holds one secret. Create separate links for multiple values.</p>
  <p><strong>Q: Does t2em work on mobile?</strong><br>A: Yes — any modern browser works. The Web UI is responsive and requires no app installation.</p>
  <p><strong>Q: Can I send the link through messengers?</strong><br>A: No — do not paste a secret link into Slack, WhatsApp, Discord, Telegram or iMessage. These services perform a GET request to generate link previews (TelegramBot, Slackbot-LinkExpanding, Discordbot), which consumes the drop before the recipient ever sees it. NIST even recorded this as CVE-2018-20436: Telegram servers send GET requests to URLs typed in a message before it is sent. Instead, share the secret link through a channel you control (e.g. direct copy-paste), or use the native <a href="/sender">Sender</a> for live clipboard sync — via messengers you can only safely share a room link.</p>
  <p><strong>Q: How is this different from a password manager's sharing feature?</strong><br>A: t2em is stateless and ephemeral — no accounts, no storage, no history. Perfect for one-time transfers where you want zero trace.</p>
</section>

<section class="card">
  <p class="section-label">For developers</p>
  <h2>CLI, SDK, and API</h2>
  <p>t2em also offers programmatic access for automation and scripting:</p>
  <table>
    <tr><th>Tool</th><th>Install</th><th>Use case</th></tr>
    <tr><td><strong>CLI</strong></td><td><code>npm install -g @t2em/cli</code></td><td>Shell scripts, CI/CD pipelines</td></tr>
    <tr><td><strong>Python SDK</strong></td><td><code>pip install t2em</code></td><td>Python automation (≥ 3.10)</td></tr>
    <tr><td><strong>MCP server</strong></td><td><code>npm install -g @t2em/mcp</code></td><td>AI agents with MCP clients</td></tr>
  </table>
  <p>Full documentation: <a href="https://github.com/me2em-org/t2em">github.com/me2em-org/t2em</a></p>
  <p>For AI agent instructions, see the <a href="/for-agents">For Agents guide</a>.</p>
</section>

</main>
<footer>
  <p class="note">t2em: zero-knowledge, one-time secrets. The relay stores ciphertext only — never plaintext, never keys.</p>
</footer>
</body>
</html>
`;
}

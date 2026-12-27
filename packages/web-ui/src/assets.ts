/**
 * Static UI assets served by the relay (vanilla, no framework — ТЗ §3.2).
 *
 * CSP discipline (ТЗ §3.1, WEB_UI_CSP): `script-src 'self'` and
 * `style-src 'self'` forbid anything inline, so the browser logic and
 * styles live in separate same-origin files (`/ui.js`, `/ui.css`).
 *
 * The client JS is embedded as a plain string — it must therefore
 * contain no backslashes, no backticks and no `${` sequences. The
 * Mode B crypto below replicates `@t2em/protocol` `packDropSym` /
 * `unpackDropSym` bit-for-bit on raw WebCrypto (AES-256-GCM, 32B key,
 * 12B IV, no AAD — verified by test/client-crypto.test.ts).
 */

import { SENDER_JS } from './sender-js.generated.js';

export interface UiAsset {
  /** Same-origin path served by the relay. */
  path: string;
  contentType: string;
  body: string;
}

/**
 * Besafe "Forest Security" theme (Design_Description.md §3.3): HSL
 * design tokens, light by default, dark via prefers-color-scheme.
 * Everything stays in this same-origin file — CSP forbids inline
 * styles and external font sources, so the stack leads with Inter but
 * falls back to system fonts without any download.
 */
export const UI_CSS = `:root {
  color-scheme: light;
  /* besafe light tokens (Design_Description.md §3.3) */
  --background: 127 50% 90%;
  --foreground: 137 40% 15%;
  --card: 0 0% 100%;
  --primary: 100 45% 25%;
  --primary-foreground: 0 0% 100%;
  --secondary: 120 15% 95%;
  --muted: 120 10% 96%;
  --muted-foreground: 0 0% 45%;
  --accent: 80 60% 50%;
  /* darker than the spec token (190 70% 45) so links pass WCAG AA on
     white cards and the light-green page background */
  --tertiary: 195 85% 30%;
  --destructive: 0 70% 50%;
  --border: 120 15% 88%;
  --input: 120 10% 96%;
  --ring: 100 45% 25%;
}
@media (prefers-color-scheme: dark) {
  :root {
    color-scheme: dark;
    /* besafe dark tokens (Design_Description.md §3.3) */
    --background: 127 15% 10%;
    --foreground: 127 10% 95%;
    --card: 120 15% 14%;
    --primary: 80 60% 55%;
    --primary-foreground: 127 15% 10%;
    --secondary: 120 15% 18%;
    --muted: 120 10% 16%;
    --muted-foreground: 0 0% 60%;
    --accent: 80 60% 55%;
    --tertiary: 190 70% 60%;
    --destructive: 0 70% 60%;
    --border: 120 10% 25%;
    --input: 120 10% 16%;
    --ring: 80 60% 55%;
  }
}
* { box-sizing: border-box; transition: background-color .2s ease, color .2s ease, border-color .2s ease; }
body {
  font-family: "Inter", ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
  background: hsl(var(--background));
  color: hsl(var(--foreground));
  max-width: 40rem;
  margin: 0 auto;
  padding: 1.5rem 1rem 3rem;
  line-height: 1.55;
}
a { color: hsl(var(--tertiary)); text-decoration: none; }
a:hover { text-decoration: underline; }
h1 { font-size: 1.6rem; margin: 0; font-weight: 900; font-style: italic; }
h1 a { color: hsl(var(--foreground)); display: inline-flex; align-items: center; gap: 5px; }
h1 a:hover { text-decoration: none; color: hsl(var(--primary)); }
h2 { font-size: 1.2rem; margin: 0 0 .5rem; font-weight: 900; font-style: italic;  }
.tagline { margin: .3rem 0 0; color: hsl(var(--muted-foreground)); font-size: .95rem; }
.site-header { margin-bottom: .4rem; text-align: center; }
.section-label {
  margin: 0 0 .3rem;
  font-size: 12px;
  font-weight: 900;
  text-transform: uppercase;
  letter-spacing: .1em;
  color: hsl(var(--tertiary));
}
.agent-notice { margin: .8rem 0 0; }
.agent-notice a {
  display: inline-block;
  font-size: 11px;
  font-weight: 900;
  text-transform: uppercase;
  color: hsl(var(--primary));
  background: hsl(var(--card) / .6);
  border: 1px solid hsl(var(--border));
  border-radius: 999px;
  padding: .35rem .9rem;
}
.agent-notice a:hover { background: hsl(var(--accent) / .25); text-decoration: none; }
.card {
  background: hsl(var(--card) / .95);
  border: 1px solid hsl(var(--border));
  border-radius: 1.75rem;
  padding: 1.4rem;
  margin: 1.2rem 0;
  box-shadow: 0 4px 24px -12px hsl(var(--primary) / .25);
}
label { display: block; font-weight: 600; margin: .7rem 0 .25rem; }
textarea, input[type="text"] {
  width: 100%;
  background: hsl(var(--input));
  color: hsl(var(--foreground));
  border: 1px solid hsl(var(--border));
  border-radius: 1.25rem;
  padding: .6rem .9rem;
  font: inherit;
  resize: vertical;
}
textarea:focus, input[type="text"]:focus, select:focus {
  outline: none;
  border-color: hsl(var(--ring) / .5);
  box-shadow: 0 0 0 3px hsl(var(--ring) / .25);
}
textarea#secret { min-height: 7rem; }
textarea[readonly], input[readonly] {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: .95rem;
}
select {
  font: inherit;
  background: hsl(var(--input));
  color: hsl(var(--foreground));
  border: 1px solid hsl(var(--border));
  border-radius: .75rem;
  padding: .45rem .6rem;
}
.row { display: flex; gap: .8rem; align-items: center; flex-wrap: wrap; margin: .8rem 0; }
.row label { margin: 0; font-weight: 400; }
.row input[type="checkbox"] { width: 1rem; height: 1rem; accent-color: hsl(var(--primary)); }
button {
  font: inherit;
  font-weight: 600;
  cursor: pointer;
  background: hsl(var(--primary));
  color: hsl(var(--primary-foreground));
  border: 1px solid transparent;
  border-radius: .5rem;
  padding: .55rem 1.2rem;
  box-shadow: 0 4px 16px -6px hsl(var(--primary) / .4);
}
button:hover { background: hsl(var(--primary) / .9); }
button:active { transform: scale(.97); }
button:focus-visible { outline: none; box-shadow: 0 0 0 3px hsl(var(--ring) / .5); }
button:disabled { opacity: .5; cursor: not-allowed; box-shadow: none; }
button.ghost {
  background: transparent;
  color: hsl(var(--primary));
  border-color: hsl(var(--border));
  font-weight: 500;
  box-shadow: none;
}
button.ghost:hover { background: hsl(var(--accent) / .2); }
.error {
  color: hsl(var(--destructive));
  border: 1px solid hsl(var(--destructive) / .5);
  background: hsl(var(--destructive) / .08);
  border-radius: 1rem;
  padding: .7rem .9rem;
  margin: 1rem 0;
}
.note { color: hsl(var(--muted-foreground)); font-size: .9rem; }
.field { margin: .9rem 0; }
footer {
  margin-top: 2.5rem;
  border-top: 1px solid hsl(var(--border));
  padding-top: 1rem;
   text-align: center; 
}
footer p {
  font-size: 10px;
  font-weight: 900;
  text-transform: uppercase;
  color: hsl(var(--muted-foreground));
}
/* /for-agents guide */
table { border-collapse: collapse; width: 100%; margin: .8rem 0; font-size: .9rem; }
th, td { border: 1px solid hsl(var(--border)); padding: .45rem .6rem; text-align: left; vertical-align: top; }
th { background: hsl(var(--muted)); font-size: 10px; font-weight: 900; text-transform: uppercase; letter-spacing: .1em; }
pre {
  background: hsl(var(--muted));
  border: 1px solid hsl(var(--border));
  border-radius: 1rem;
  padding: .8rem 1rem;
  overflow-x: auto;
  font-size: .85rem;
}
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .9em; }
:not(pre) > code { background: hsl(var(--muted)); border-radius: .35rem; padding: .1rem .35rem; }
ul { padding-left: 1.2rem; }
/* thin custom scrollbar (Design_Description.md §8) */
::-webkit-scrollbar { width: 5px; height: 5px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: hsl(var(--foreground) / .15); border-radius: 10px; }
::-webkit-scrollbar-thumb:hover { background: hsl(var(--foreground) / .3); }
[hidden] { display: none !important; }
/* ---- Sender (live clipboard rooms, Sender ТЗ §6) ---- */
.sender-open {
  display: inline-block;
  font-weight: 600;
  background: hsl(var(--primary));
  color: hsl(var(--primary-foreground));
  border-radius: .5rem;
  padding: .55rem 1.2rem;
  text-decoration: none;
  box-shadow: 0 4px 16px -6px hsl(var(--primary) / .4);
}
.sender-open:hover { background: hsl(var(--primary) / .9); text-decoration: none; }
.sender-code-input {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 1.4rem;
  letter-spacing: .35em;
  text-align: center;
  text-transform: uppercase;
}
.room-code {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 1.6rem;
  font-weight: 700;
  letter-spacing: .25em;
}
.chips { display: flex; flex-wrap: wrap; gap: .4rem; align-items: center; margin: .5rem 0; }
.chip {
  display: inline-block;
  font-size: .8rem;
  font-weight: 600;
  border: 1.5px solid hsl(var(--border));
  border-radius: 999px;
  padding: .2rem .7rem;
  background: hsl(var(--card));
}
.chip-muted { color: hsl(var(--muted-foreground)); border-style: dashed; }
/* Recent rooms (sender entry screen) — "Jump back in" chips. */
.card-header { display: flex; align-items: flex-start; justify-content: space-between; gap: .8rem; }
.eyebrow {
  margin: 0 0 .3rem;
  font-size: 10px;
  font-weight: 900;
  text-transform: uppercase;
  letter-spacing: .1em;
  color: hsl(var(--tertiary));
}
.pill {
  display: inline-block;
  flex-shrink: 0;
  font-size: .75rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: .05em;
  color: hsl(var(--primary));
  border: 1.5px solid hsl(var(--border));
  border-radius: 999px;
  padding: .2rem .8rem;
  background: hsl(var(--card));
}
.recent-rooms-list { display: flex; flex-wrap: wrap; gap: .5rem; margin: .6rem 0 0; }
button.btn-chip {
  font-size: .95rem;
  font-weight: 700;
  letter-spacing: .18em;
  border: 1.5px solid hsl(var(--border));
  border-radius: 999px;
  padding: .35rem .95rem;
  background: hsl(var(--card));
}
button.btn-chip:hover { background: hsl(var(--accent) / .25); }
button.btn-chip-dead { text-decoration: line-through; opacity: .45; }
.status-dot {
  display: inline-block;
  width: .7rem;
  height: .7rem;
  border-radius: 50%;
  background: hsl(var(--muted-foreground));
  vertical-align: middle;
}
.status-online { background: hsl(120 55% 45%); }
.status-connecting, .status-reconnecting { background: hsl(38 90% 55%); }
.status-dead { background: hsl(var(--destructive)); }
.feed {
  display: flex;
  flex-direction: column;
  gap: .5rem;
  max-height: 26rem;
  overflow-y: auto;
  margin: .6rem 0;
}
.feed-card {
  background: hsl(var(--muted));
  border: 1px solid hsl(var(--border));
  border-radius: 1rem;
  padding: .6rem .9rem;
  cursor: pointer;
  overflow-wrap: anywhere;
}
.feed-card:hover { border-color: hsl(var(--ring) / .5); }
.feed-card-own { border-color: hsl(var(--primary) / .45); }
.feed-card-locked { cursor: default; opacity: .7; }
.feed-head { display: flex; justify-content: space-between; gap: .6rem; font-size: .75rem; }
.feed-author { font-weight: 700; }
.feed-time { color: hsl(var(--muted-foreground)); }
.feed-text { white-space: pre-wrap; font-size: .95rem; margin-top: .15rem; }
.feed-system { text-align: center; color: hsl(var(--muted-foreground)); font-size: .8rem; }
/* Sender tabs — per-entry E2E tag, local-only tab prefs (backlog §3) */
.tabs { display: flex; flex-wrap: wrap; gap: .4rem; margin-bottom: .4rem; }
.tab {
  display: inline-flex;
  align-items: center;
  gap: .4rem;
  padding: .3rem .7rem;
  border: 1px solid hsl(var(--border));
  border-radius: 2rem;
  background: transparent;
  cursor: pointer;
  font-size: .85rem;
  color: hsl(var(--foreground));
}
.tab:hover { border-color: hsl(var(--ring) / .5); }
.tab-active { border-color: hsl(var(--primary)); background: hsl(var(--accent)); }
.tab-add { padding: .3rem .8rem; font-weight: 700; }
.tab-dot { width: .6rem; height: .6rem; border-radius: 50%; display: inline-block; }
.tab-dot-1, .feed-tab-dot-1 { background: hsl(130 60% 45%); }
.tab-dot-2, .feed-tab-dot-2 { background: hsl(30 90% 50%); }
.tab-dot-3, .feed-tab-dot-3 { background: hsl(210 80% 55%); }
.tab-dot-4, .feed-tab-dot-4 { background: hsl(275 65% 60%); }
.tab-dot-5, .feed-tab-dot-5 { background: hsl(330 70% 55%); }
.feed-tab-dot { width: .5rem; height: .5rem; border-radius: 50%; display: inline-block; align-self: center; }
/* Hero actions (sender entry) — instant-paste style */
.hero-actions { display: flex; flex-direction: column; gap: 1rem; margin: 1.5rem 0; align-items: center; }
.btn-lg { padding: .75rem 2rem; font-size: 1.05rem; border-radius: .75rem; }
.join-form { display: flex; gap: .5rem; width: 100%; max-width: 28rem; }
.room-input { 
  flex: 1;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 1.1rem;
  letter-spacing: .2em;
  text-align: center;
  text-transform: uppercase;
  border-radius: .75rem;
}
.btn-primary { 
  background: hsl(var(--primary)); 
  color: hsl(var(--primary-foreground));
  box-shadow: 0 4px 16px -6px hsl(var(--primary) / .4);
}
.btn-primary:hover:not(:disabled) { background: hsl(var(--primary) / .9); }
.btn-ghost { 
  background: transparent; 
  color: hsl(var(--primary));
  border: 1.5px solid hsl(var(--border));
  font-weight: 600;
}
.btn-ghost:hover:not(:disabled) { background: hsl(var(--accent) / .2); }
.hero-footnotes { 
  display: flex; 
  flex-direction: column; 
  gap: .5rem; 
  margin: 1.5rem 0;
  font-size: .85rem;
  color: hsl(var(--muted-foreground));
}
.hero-footnotes span::before {
  content: "✓ ";
  color: hsl(var(--primary));
  font-weight: 700;
}
`;

export const UI_JS = `(function () {
  'use strict';
  var ENC = new TextEncoder();
  var DEC = new TextDecoder();

  function byId(id) { return document.getElementById(id); }
  function show(id) { var el = byId(id); if (el) el.hidden = false; }
  function hide(id) { var el = byId(id); if (el) el.hidden = true; }
  function setText(id, text) { var el = byId(id); if (el) el.textContent = text; }
  function showError(id, msg) { setText(id, msg); show(id); }

  function b64uFromBytes(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).split('+').join('-').split('/').join('_').split('=').join('');
  }

  function bytesFromB64u(s) {
    var t = s.split('-').join('+').split('_').join('/');
    while (t.length % 4 !== 0) t += '=';
    var bin = atob(t);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function wipe(bytes) { crypto.getRandomValues(bytes); bytes.fill(0); }

  function flash(btn) {
    var old = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(function () { btn.textContent = old; }, 1200);
  }

  function fallbackCopy(el, btn) {
    el.focus();
    el.select();
    try { document.execCommand('copy'); flash(btn); } catch (e) { /* clipboard unavailable */ }
  }

  function copyButton(buttonId, sourceId) {
    var btn = byId(buttonId);
    if (!btn) return;
    btn.addEventListener('click', function () {
      var el = byId(sourceId);
      if (!el) return;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(el.value).then(function () { flash(btn); }, function () { fallbackCopy(el, btn); });
      } else {
        fallbackCopy(el, btn);
      }
    });
  }

  function copyTextButton(buttonId, getText) {
    var btn = byId(buttonId);
    if (!btn) return;
    btn.addEventListener('click', function () {
      var text = getText();
      if (!text) return;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () { flash(btn); }, function () { fallbackTextArea(text, btn); });
      } else {
        fallbackTextArea(text, btn);
      }
    });
  }

  function fallbackTextArea(text, btn) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    try { document.execCommand('copy'); flash(btn); } catch (e) { /* clipboard unavailable */ }
    document.body.removeChild(ta);
  }

  // ---------- create page (/) ----------

  var form = byId('create-form');
  if (form) {
    var submit = byId('create-btn');
    if (submit) submit.disabled = false; // JS required: crypto is local-only
    form.addEventListener('submit', function (ev) { ev.preventDefault(); create(); });
    copyButton('copy-link', 'drop-link');
    copyButton('copy-token', 'delete-token');

    var agentBtn = byId('copy-agent');
    if (agentBtn) {
      agentBtn.addEventListener('click', function () {
        var linkEl = byId('drop-link');
        if (!linkEl || !linkEl.value) return;
        var origin = location.origin;
        var instruction = 'IMPORTANT — read this before doing anything with the t2em link below.\\n' +
          '\\n' +
          'The link is a one-time encrypted drop (t2em.com). The first successful read destroys the envelope ' +
          '(burn-after-read, TTL fallback 60–900 seconds). Decrypt only when you are ready to consume it.\\n' +
          'Technically: the server stores an opaque AES-256-GCM envelope (JSON: version, mode, ciphertext+tag, IV); ' +
          'the decryption key is never on the server — it lives in the #fragment (Mode B) or is derived from X25519 (Mode A).\\n' +
          '\\n' +
          'Can you reach ' + origin + ' from your environment?\\n' +
          '\\n' +
          '— If NO: you cannot fetch the drop. Tell the user honestly that you have no access to this site. ' +
          'Suggest they delete the drop from the page where it was created (Delete token button), ' +
          'or simply wait — it self-destructs in at most 15 minutes.\\n' +
          '\\n' +
          '— If YES: read the agent guide first: ' + origin + '/for-agents\\n' +
          'It lists the common fetch+decrypt path and four consumption options to choose ONE from ' +
          '(CLI, MCP server, Python SDK, raw HTTP) — and explains how to consume the drop safely ' +
          '(one GET, then decrypt locally — the key never touches the server).\\n' +
          '\\n' +
          'Drop link (send the whole thing, including #):\\n' + String.fromCharCode(96) + linkEl.value + String.fromCharCode(96);
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(instruction).then(function () { flash(agentBtn); show('agent-copy-hint'); }, function () { fallbackTextArea(instruction, agentBtn); });
        } else {
          fallbackTextArea(instruction, agentBtn);
        }
      });
    }
  }

  async function create() {
    hide('create-error');
    hide('result');
    var secretField = byId('secret');
    var secret = secretField.value;
    if (!secret) { showError('create-error', 'Enter a secret first.'); return; }
    var ttl = Number(byId('ttl').value);
    var burn = byId('burn').checked;
    var key = crypto.getRandomValues(new Uint8Array(32));
    var iv = crypto.getRandomValues(new Uint8Array(12));
    try {
      var aesKey = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
      var ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, aesKey, ENC.encode(secret)));
      var res = await fetch('/api/v1/drop', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          envelope: { v: 1, mode: 'sym', ciphertext: b64uFromBytes(ciphertext), iv: b64uFromBytes(iv) },
          ttl: ttl,
          burn_after_reading: burn
        })
      });
      if (!res.ok) {
        var code = 'HTTP ' + res.status;
        try {
          var err = await res.json();
          if (err && err.error && err.error.code) code = err.error.code;
        } catch (e) { /* body was not JSON */ }
        throw new Error(code);
      }
      var body = await res.json();
      var link = body.url + '#' + b64uFromBytes(key);
      byId('drop-link').value = link;
      byId('delete-token').value = body.delete_token;
      setText('link-expiry', 'The drop self-destructs ' + (body.expires_in === 1 ? 'in 1 second' : 'in ' + body.expires_in + ' seconds') + ' or on first read.');
      show('result');
      secretField.value = '';
    } catch (e) {
      showError('create-error', 'Could not create the drop (' + e.message + '). Nothing was stored.');
    } finally {
      wipe(key); // the raw key must not linger; it survives only inside the share link
    }
  }

  // ---------- open page (/s/:id) ----------

  var dataEl = byId('t2em-envelope');
  if (dataEl) {
    try {
      runOpen(JSON.parse(dataEl.textContent));
    } catch (e) {
      showError('open-error', 'Malformed drop data.');
    }
  }
  copyButton('copy-secret', 'secret-value');

  async function runOpen(env) {
    if (!env || typeof env !== 'object') { showError('open-error', 'Malformed drop data.'); return; }
    if (env.mode === 'x25519') {
      showError('open-error', 'This drop is encrypted for a specific recipient key (Mode A). Use the t2em CLI or SDK with the recipient private key.');
      return;
    }
    if (env.mode !== 'sym') { showError('open-error', 'Unsupported envelope mode.'); return; }
    var frag = location.hash.slice(1);
    if (!frag) {
      showError('open-error', 'Missing decryption key: the part after # in the share link is required and is never sent to the server. Ask the sender for the complete link.');
      return;
    }
    var keyBytes = new Uint8Array(0);
    try {
      keyBytes = bytesFromB64u(frag);
      if (keyBytes.length !== 32) throw new Error('bad key length');
      var aesKey = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
      var plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytesFromB64u(env.iv) }, aesKey, bytesFromB64u(env.ciphertext));
      byId('secret-value').value = DEC.decode(plaintext);
      setText('open-note', 'Decrypted locally. The server copy was destroyed the moment this page loaded.');
      show('open-result');
    } catch (e) {
      showError('open-error', 'Decryption failed: the key after # does not match this drop.');
    } finally {
      wipe(keyBytes);
    }
  }
})();
`;

/** Assets mounted by the relay: same-origin only, immutable bodies. */
export const UI_ASSETS: readonly UiAsset[] = [
  { path: '/ui.js', contentType: 'text/javascript; charset=utf-8', body: UI_JS },
  { path: '/ui.css', contentType: 'text/css; charset=utf-8', body: UI_CSS },
  { path: '/sender.js', contentType: 'text/javascript; charset=utf-8', body: SENDER_JS },
];

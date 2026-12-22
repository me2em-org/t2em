# @t2em/cli

`t2em` — command-line client for [t2em.com](https://t2em.com)
(ТЗ `docs/TZ_t2em.md` §8.2; the binary was renamed from `t2em-cli`
to `t2em`, the npm package name stays `@t2em/cli`).

## Install

```bash
npm install -g @t2em/cli     # provides the `t2em` command
# or run without installing:
npx @t2em/cli pull "<url>"
```

## Contract (fixed in the ТЗ)

- **UNIX pipes:** secrets go through stdin, never through arguments
  (`--secret` is forbidden). Diagnostics (fingerprints, progress) go to
  **stderr** only.
- **Exit codes:** `0` success · `1` error · `2` invalid arguments.
- **Env:** `T2EM_BASE_URL` (default `https://t2em.com`).
- **Keyfiles:** written with permission `0600`, `secureWipe` after use.
  Reading a wider-permission keyfile warns but proceeds (by design —
  containers/umask scenarios); `chmod 600` is recommended.

## Commands

```
echo "secret" | t2em push --ttl 300          # Mode B
echo "secret" | t2em push --to <pubkey>      # Mode A (+ fingerprint on stderr)
t2em pull "https://t2em.com/s/abc123#xyz789"
t2em pull "https://t2em.com/s/abc123" --key ./agent.key
t2em keygen --out ./agent.key
t2em delete "https://t2em.com/s/abc123" --token <delete_token>
```

## Streams: stdout vs stderr

`push` splits payload and diagnostics:

| Stream | Content | Why |
|---|---|---|
| `stdout` | **URL only** `https://t2em.com/s/<id>#<key>` | the thing you pipe/forward |
| `stderr` | `drop <id> expires in <N>s`, `delete token: <token>` | metadata: ID, TTL, delete token |

This is intentional: `URL=$(echo "s" | t2em push --ttl 120)` must get a
**clean URL**, without noise. `delete token` is not an error — it is
diagnostics; the `push.err` file contains metadata, not errors.

```bash
# separate capture
echo "s" | t2em push --ttl 120 >/tmp/url.txt 2>/tmp/meta.txt
URL=$(cat /tmp/url.txt)
TOKEN=$(sed -n 's/^delete token: //p' /tmp/meta.txt)

# URL only (drop diagnostics)
URL=$(echo "s" | t2em push --ttl 120 2>/dev/null)

# diagnostics only (drop URL)
echo "s" | t2em push --ttl 120 >/dev/null
```

## Why stdin, not `--token s`

Secrets in argv are visible in `ps aux`, `/proc/<pid>/cmdline`, shell
history, CI/EDR logs and `set -x` traces. ТЗ §8.2 forbids `--secret`,
and `--token s` would be the same leak under another name. `stdin` is
the standard UNIX channel: works with `echo`, `printf`, `cat file`,
`pass show`, pipes, here-docs, process substitution and binary/multiline
secrets (argv cannot contain NUL).

```bash
cat secret.txt | t2em push --ttl 120
printf '%s' "$SECRET" | t2em push --ttl 120
pass show foo/bar | t2em push --ttl 120
t2em push --ttl 120 < secret.bin
```

## `--newline`

By default `pull` writes plaintext **byte-for-byte**, with no trailing
`\n` — correct for binary/exact secrets (`t2em pull "$URL" > key.bin`).
`--newline` appends `\n` after the plaintext, for terminal output or
line-oriented tools. Opt-in only, so the binary contract stays intact.

## `T2EM_BASE_URL`: correct syntax

`T2EM_BASE_URL=...` as a **standalone command** (without `export`) does
not reach the next command's environment. Use a command prefix or
`export`:

```bash
# correct: prefix for one command
T2EM_BASE_URL=http://localhost:8787 t2em push --ttl 120

# correct: export for the session
export T2EM_BASE_URL=http://localhost:8787
t2em push --ttl 120

# wrong: the variable is lost
T2EM_BASE_URL=http://localhost:8787
t2em push --ttl 120          # goes to the default https://t2em.com
```

`T2EM_BASE_URL` affects the **transport** (where the request goes), but
**not the `url` shape in the response** — the relay by contract (§5)
always returns the canonical `https://t2em.com/s/<id>`, even when POSTed
to `workers.dev`/localhost. By design, not a bug.

## `delete`: URL without `#key`

`delete` takes the URL **without the fragment** (as in the docs):

```bash
t2em delete "https://t2em.com/s/abc123" --token <delete_token>   # ✅
t2em delete "https://t2em.com/s/abc123#xyz789" --token <token>   # ❌ 403 Invalid delete token
```

The `#…` fragment is not sent to the server (RFC 3986); the CLI
mangles the request when the URL carries a fragment, and the relay
answers `403`. Pass the URL without `#key` (the key is not needed for
`delete`). For `pull`, conversely, the full URL with `#key` is required.

## Common errors

| Symptom | Cause | Fix |
|---|---|---|
| `url must point to a drop: https://<host>/s/<id>[#<key>]` | `pull` got an ID or delete-token, not a URL | pass the full URL `https://t2em.com/s/<id>#<key>` |
| `drop not found, expired or already consumed` | drop read / TTL expired / never existed (404 body is identical — anti-enumeration) | create a new drop |
| `403 Invalid delete token` | `delete` with `#key` in the URL, or a wrong token | URL without `#key`; verify the token from `push` stderr |
| `--ttl must be an integer 60..900` | TTL out of range | 60–900 |
| `DECRYPTION_FAILED` | wrong key / corrupted ciphertext; the drop is already consumed | ask for a new link |
| `MALFORMED` | envelope opened by the “wrong” mode (Mode A via Mode B and vice versa) | use the matching mode |

## Script recipes

```bash
# 1. Create a drop and keep URL + token separately
echo "s" | t2em push --ttl 120 >/tmp/url.txt 2>/tmp/meta.txt
URL=$(cat /tmp/url.txt)
TOKEN=$(sed -n 's/^delete token: //p' /tmp/meta.txt)

# 2. Read and use immediately (exact bytes, no trailing \n)
SECRET=$(t2em pull "$URL")
printf '%s' "$SECRET" | some-tool

# 3. Read with \n (terminal / line-oriented tools)
t2em pull "$URL" --newline

# 4. Delete early (if not read)
t2em delete "https://t2em.com/s/<id>" --token "$TOKEN"

# 5. Verify the drop is burned (expect exit 1 and a 404 message)
t2em pull "$URL" ; echo "exit=$?"

# 6. Local relay
T2EM_BASE_URL=http://localhost:8787 t2em push --ttl 120
```

## Mode A end-to-end

```bash
# Recipient: generate keyfile (0600), share pubkey/fingerprint
t2em keygen --out ./agent.key

# Sender: encrypt to the recipient pubkey
echo "secret" | t2em push --to <recipient_pubkey> --ttl 300

# Recipient: fetch and decrypt with the private key
t2em pull "https://t2em.com/s/<id>" --key ./agent.key
```

Verify the recipient fingerprint **out-of-band** before sending. Wrong
key → `DECRYPTION_FAILED`; wider-than-`0600` keyfile permissions →
warning (the pull continues, by design);
fingerprint splicing → refusal.

## Status

**Implemented (Этап 3).** All four commands, Mode A and Mode B, keyfile
handling (0600 + `secureWipe`), injectable transport — the command
suite is integration-tested against the real relay Hono app
(`packages/cli/test/commands.test.ts`).

## Development

```bash
pnpm install && pnpm -r build
echo "secret" | node packages/cli/dist/main.js push --ttl 120   # T2EM_BASE_URL to override the host
```
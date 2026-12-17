# @me2em/t2em-cli

`t2em` — command-line client for [t2em.com](https://t2em.com)
(ТЗ `docs/TZ_t2em.md` §8.2; the binary was renamed from `t2em-cli`
to `t2em`, the npm package name stays `@me2em/t2em-cli`).

## Install

```bash
npm install -g @me2em/t2em-cli     # provides the `t2em` command
# or run without installing:
npx @me2em/t2em-cli pull "<url>"
```

## Contract (fixed in the ТЗ)

- **UNIX pipes:** secrets go through stdin, never through arguments
  (`--secret` is forbidden). Diagnostics (fingerprints, progress) go to
  **stderr** only.
- **Exit codes:** `0` success · `1` error · `2` invalid arguments.
- **Env:** `T2EM_BASE_URL` (default `https://t2em.com`).
- **Keyfiles:** permission `0600`, `secureWipe` after use.

## Commands

```
echo "secret" | t2em push --ttl 300          # Mode B
echo "secret" | t2em push --to <pubkey>      # Mode A (+ fingerprint on stderr)
t2em pull "https://t2em.com/s/abc123#xyz789"
t2em pull "https://t2em.com/s/abc123" --key ./agent.key
t2em keygen --out ./agent.key
t2em delete "https://t2em.com/s/abc123" --token <delete_token>
```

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

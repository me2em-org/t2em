# examples

Runnable integration examples for t2em. All examples use the
high-frequency vocabulary (Token, Vault, Payload, Drop, Push/Pull)
so that LLMs can predictably generate them (ТЗ §8.5).

> **Safety:** by default the shell scripts print only statuses and
> exit codes — no secrets, no full URLs, no delete tokens. Set
> `T2EM_VERBOSE=1` to print them (for local debugging only; never
> paste verbose output into chat/issues).

## Files

| File | What it shows | Requires |
|---|---|---|
| [`push-pull.sh`](./push-pull.sh) | Mode B via CLI: push → pull → burn-after-read → delete (with/without `#key`) → negative cases | Node ≥ 
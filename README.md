# t2em — Zero-Knowledge Token Transfer

[![CI & Security](https://github.com/me2em-org/t2em/actions/workflows/ci-security.yml/badge.svg)](https://github.com/me2em-org/t2em/actions/workflows/ci-security.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![npm: @me2em/t2em-cli](https://img.shields.io/npm/v/%40me2em/t2em-cli)](https://www.npmjs.com/package/@me2em/t2em-cli)
[![PyPI: t2em](https://img.shields.io/pypi/v/t2em)](https://pypi.org/project/t2em/)

`t2em.com` — эфемерная zero-knowledge доставка секретов (Blind Relay):
сервер хранит только AES-256-GCM-конверт и **никогда** не видит ни
plaintext, ни ключи, ни метаданные. Каждый drop читается **ровно один
раз** (burn-after-read) и умирает по TTL (60–900 с). Часть экосистемы
[Me2eM](https://github.com/me2em-org) (Identity → Handle → SubHandle,
Ed25519-производные децентрализованные личности).

> **LLM-агенты:** не открывайте HTML-страницу `/s/<id>` — этот GET
> сжигает drop. Читайте гайд [`https://t2em.com/for-agents`](https://t2em.com/for-agents)
> и потребляйте через API: один GET + локальная расшифровка.

---

## Quick start (30 секунд)

**Веб-интерфейс:** откройте [t2em.com](https://t2em.com), вставьте
секрет, нажмите «Create secure link» — получите ссылку вида
`https://t2em.com/s/<id>#<ключ>`. Отправьте её получателю **целиком** —
первое открытие покажет секрет и уничтожит drop.

**CLI (one-liner, Node ≥ 22.6):**

```bash
npx @me2em/t2em-cli pull "https://t2em.com/s/<id>#<ключ>" --newline
```

**Python (≥ 3.10):**

```python
from t2em import T2emClient

client = T2emClient("https://t2em.com")
drop = client.push(secret="sk-live-…", ttl=300)      # Mode B, burn-after-read
secret = client.pull_text(drop.url)                  # один GET + локальная расшифровка
client.delete(drop.id, drop.delete_token)            # досрочное уничтожение (опционально)
```

---

## Два режима шифрования

t2em всегда шифрует секрет **локально у отправителя** (AES-256-GCM);
relay видит только непрозрачный конверт. Режимы различаются тем, **как
договариваются о ключе**.

### Mode B — Zero-Key Bootstrap (симметричный, по умолчанию)

Ключ — 32 случайных байта, генерируются при создании drop'а и
**не отправляются на сервер**: они едут в URL-фрагменте после `#`
(RFC 3986 — браузеры не отсылают фрагменты). Ссылка целиком
(`…/s/<id>#<ключ>`) содержит и id, и ключ — больше ничего
согласовывать не нужно.

- **Плюс:** нулевая настройка, работает в любом канале (мессенджер,
  чат с агентом, e-mail).
- **Минус:** кто получил ссылку целиком — получил и ключ; защита —
  one-time чтение и TTL. Если канал скомпрометирован после доставки и
  прочтения — секрета уже не существует (drop сожжён).
- Используется Web UI по умолчанию; CLI `t2em push` без `--to`;
  Python `client.push(secret=…)`.

### Mode A — Asymmetric E2EE (X25519, для повторяющихся получателей)

Ключ вообще не передаётся: `shared = X25519(ephemeral_priv,
recipient_pub)` → `HKDF-SHA256(shared, salt = eph_pub || recipient_pub,
info = "me2em/crypto/v1/t2em-drop", 32B)` → AES-256-GCM. В URL **нет
ключа** — только id; конверт несёт одноразовый `ephemeralPubKey`
отправителя.

- Расшифровать может **только владелец статического приватного
  X25519-ключа** (keyfile §8.2): даже полная утечка ссылки и канала не
  даёт доступа.
- Перед отправкой стороны сверяют **fingerprint** получателя (16
  символов base64url, 96 бит) вне канала.
- Используется: CLI `t2em push --to <pubkey>` / `t2em pull --key <file>`;
  Python `push(secret=…, recipient_pubkey=…)` /
  `pull_text(url, recipient_privkey=…)`; MCP `t2em_push`/`t2em_pull`.
- **В Web UI Mode A недоступен** (ни создать, ни открыть) — там чистый
  Mode B в обе стороны.

---

## Установка

| # | Клиент | Для кого | Команда |
|---|--------|----------|---------|
| 1 | **CLI** | shell / автоматизация | `npm install -g @me2em/t2em-cli` (бинарник `t2em`) |
| 2 | **MCP-сервер** | MCP-совместимые агенты | `npm install -g @me2em/t2em-mcp-server` (бинарник `t2em-mcp`) |
| 3 | **Python SDK** | Python ≥ 3.10 | `pip install t2em` |
| 4 | Библиотеки протокола | встраивание | npm `@me2em/t2em-protocol` / Python низкоуровневый фасад |
| — | Web UI | люди | просто [t2em.com](https://t2em.com) |

Публикуемые npm-пакеты монорепо: `@me2em/t2em-protocol`,
`@me2em/t2em-cli`, `@me2em/t2em-mcp-server`
(`@me2em/t2em-relay-server` и `@me2em/t2em-web-ui` — для self-hosting).

---

## CLI (`t2em`)

Контракт (ТЗ §8.2): секреты — **только через stdin** (`--secret`
запрещён), диагностика — в stderr, коды выхода `0`/`1`/`2`,
базовый URL переопределяется `T2EM_BASE_URL`.

```bash
echo "secret" | t2em push --ttl 300          # Mode B → ссылка в stdout, delete_token в stderr
echo "secret" | t2em push --to <pubkey>      # Mode A (+ fingerprint в stderr)
t2em pull "https://t2em.com/s/abc123#xyz789" # Mode B: plaintext в stdout (без \n)
t2em pull "https://t2em.com/s/abc123" --key ./agent.key   # Mode A
t2em keygen --out ./agent.key                # keyfile §8.2 (0600)
t2em delete "https://t2em.com/s/abc123" --token <delete_token>
```

`--newline` добавляет `\n` после plaintext (для `$(...)`).

## Python SDK

Только PyCA `cryptography` как крипто-зависимость; сеть — stdlib
`urllib` (без requests/httpx).

```python
from t2em import T2emClient, generate_x25519_keypair

client = T2emClient("https://t2em.com")

# Mode B
drop = client.push(secret="…", ttl=300)
secret = client.pull_text(drop.url)

# Mode A
keys = generate_x25519_keypair()
drop = client.push(secret="…", recipient_pubkey=keys.public_key)
secret = client.pull_text(drop.url, recipient_privkey=keys.private_key)

client.delete(drop.id, drop.delete_token)
```

Низкоуровневый фасад §3.6: `pack_drop` / `unpack_drop` +
`validate_envelope` — для пайплайнов, забирающих конверт сами.
Конверт, открытый «чужим» режимом, отклоняется (`MALFORMED`).

## MCP-сервер

```bash
npm install -g @me2em/t2em-mcp-server
```

Регистрация в MCP-клиенте:

```json
{
  "mcpServers": {
    "t2em": { "command": "t2em-mcp" }
  }
}
```

Без глобальной установки: `{"command":"npx","args":["-y","@me2em/t2em-mcp-server"]}`.

Шесть инструментов: `t2em_keygen`, `t2em_push`, `t2em_pull`
(возвращает хэндл `sec_…` — plaintext остаётся во внутрипроцессном
vault'е и не попадает в диалог), `t2em_http_request` (SSRF-guard,
подстановка `{{sec_…}}` в заголовки/тело), `t2em_wipe_secret`,
`t2em_list_secrets`.

## Протокол (конверт v1)

`GET /api/v1/drop/<id>` возвращает конверт и **сжигает** drop
(GETDEL):

```json
{"v":1,"mode":"sym","ciphertext":"…","iv":"…"}
{"v":1,"mode":"x25519","ciphertext":"…","iv":"…","ephemeralPubKey":"…"}
```

- Все строковые поля — base64url без паддинга (RFC 4648 §5).
- `ciphertext` — AES-256-GCM ct + 16-байтовый auth tag; `iv` — 12 B;
  `ephemeralPubKey` — 32 B (только Mode A).
- Ключ **не в конверте**: Mode B — фрагмент `#` (43 симв. b64u = 32 B);
  Mode A — выводится через X25519+HKDF (см. выше).

**HTTP-поверхность:** `POST /api/v1/drop` `{envelope, ttl,
burn_after_reading}` → `201 {id, url, expires_in, delete_token}`;
`GET /s/:id` — HTML-страница для людей (сжигает drop, расшифровка в
браузере; с `Accept: application/json` возвращает конверт JSON);
`DELETE /api/v1/drop/:id` с заголовком `x-delete-token` — досрочное
уничтожение. `429` — rate limit (чтите `Retry-After`); тела `404`
байт-в-байт одинаковы для «нет / истёк / прочитан» (anti-enumeration).

**Ошибки §4.5** — единая поверхность `КОД: сообщение`
(`UNSUPPORTED_VERSION` / `MALFORMED` / `INVALID_LENGTH` /
`INVALID_IV` / `DECRYPTION_FAILED`); ветвь по коду, не по тексту.

**Keyfile §8.2:** `version/type/privateKey/publicKey/createdAt/
fingerprint(16)`, права `0600`, `secureWipe` после загрузки;
fingerprint самоверифицируется (сплайсинг → отказ); legacy-формат
читается. Валидация одна на всех клиентов: `parseKeyFileJson` в
`@me2em/t2em-protocol`. Тест-векторы: `vectors/t2em-drop.v1.json`
(25 векторов, бит-в-бит TS↔Python).

## Self-hosting relay

```bash
node packages/relay-server/dist/node.js   # http://localhost:8787/healthz
```

Storage: Upstash REST (prod, Workers-деплой через `infra/`) или
RAM-only адаптер для разработки. Тела запросов, IP, User-Agent — не
логируются (zero-logging, ТЗ §6). Детали —
`packages/relay-server/README.md`.

## Модель безопасности

1. Шифрование локально; ключи не покидают клиента (Mode B —
   `#`-фрагмент, Mode A — X25519+HKDF).
2. Relay хранит непрозрачный конверт с TTL; GETDEL = ровно одно чтение.
3. Ничего не логируется: plaintext, ключи, метаданные, IP, UA, тела.
4. Web UI под строгим CSP (`script-src 'self'`, без inline), envelope
   встраивается как `application/json` с экранированием `</script>`.
5. Все секретные буферы затираются двухпроходно (`secureWipe`) —
   mitigация, не гарантия.

## Структура монорепозитория (ТЗ §3.3)

```
t2em/
├── packages/
│   ├── protocol/       @me2em/t2em-protocol      — криптографическое ядро (Mode A/B)
│   ├── relay-server/   @me2em/t2em-relay-server  — Blind Relay (Workers + Node)
│   ├── cli/            @me2em/t2em-cli           — бинарник t2em (push/pull/keygen/delete)
│   ├── mcp-server/     @me2em/t2em-mcp-server    — MCP-сервер (6 tools, SSRF-guard)
│   └── web-ui/         @me2em/t2em-web-ui        — Web UI (vanilla JS, без фреймворков)
├── python-sdk/         t2em                      — Python SDK (PyPI)
├── docs/               ТЗ и документация
├── infra/              Wrangler / Docker конфиги
└── examples/           Примеры интеграции
```

**Правило зависимостей (ТЗ §3.5):** строго вверх
(`protocol → @me2em/crypto → @me2em/core`); внутри монорепо — только
`workspace:^`. npm-зависимости между `@me2em/*` и `@we2em/*`
запрещены — интеграция с we2em.com только runtime (HTTP/OIDC).

## Разработка

Требования: Node ≥ 22.6, pnpm ≥ 10 (включён `packageManager`).

```bash
pnpm install
pnpm build       # топологическая сборка: protocol → остальные
pnpm test        # vitest во всех пакетах
pnpm typecheck
pnpm lint
```

Релизы: тег `v*` → GitHub Actions публикует npm-пакеты через Trusted
Publishing (OIDC, без токенов и OTP); PyPI — тот же OIDC-путь.

Нормативные документы: [`docs/TZ_t2em.md`](./docs/TZ_t2em.md) (v2.0
Final), [`docs/TZ_t2em_v2.1.md`](./docs/TZ_t2em_v2.1.md), индекс —
[`docs/README.md`](./docs/README.md). Крипто-ядро — `@me2em/crypto`
(v1.1.0-rc.2); прямое использование `@noble/*` в прикладном коде
запрещено (§4.1).

## Roadmap

| Этап | Содержание | Статус |
|---|---|---|
| 0 | Скелет монорепо, CI (gitleaks + build/test + CodeQL), freeze-константы протокола | **готово** |
| 1 | MVP: Mode B, Blind Relay API v1, Upstash, деплой Workers | **готово, live: t2em.com** |
| 2 | Mode A (X25519 + fingerprint), тест-векторы `vectors/t2em-drop.v1.json` | **готово** |
| 3 | `@me2em/t2em-cli` | **готово** |
| 4 | Python SDK (PyCA `cryptography`), bit-compat с векторами | **готово, PyPI 0.6.0** |
| 5 | `@me2em/t2em-mcp-server` (6 tools, SSRF-guard, InMemorySecretVault) | **готово** |
| 6 | Приёмка по ТЗ §17, security review, npm-публикация (Trusted Publishing) | **в процессе** |
| 7 | ТЗ v2.1: P0 abuse-limits, P1 криптоконтракт, P2 error surface + keyfile в MCP + доки | **готово** |

## License

[Apache-2.0](./LICENSE)

# t2em — Zero-Knowledge Token Transfer

[![CI & Security](https://github.com/me2em-org/t2em/actions/workflows/ci-security.yml/badge.svg)](https://github.com/me2em-org/t2em/actions/workflows/ci-security.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![npm: @t2em/cli](https://img.shields.io/npm/v/%40t2em/cli)](https://www.npmjs.com/package/@t2em/cli)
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
npx @t2em/cli pull "https://t2em.com/s/<id>#<ключ>" --newline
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
| 1 | **CLI** | shell / автоматизация | `npm install -g @t2em/cli` (бинарник `t2em`) |
| 2 | **MCP-сервер** | MCP-совместимые агенты | `npm install -g @t2em/mcp` (бинарник `t2em-mcp`) |
| 3 | **Python SDK** | Python ≥ 3.10 | `pip install t2em` |
| 4 | Библиотеки протокола | встраивание | npm `@t2em/protocol` / Python низкоуровневый фасад |
| — | Web UI | люди | просто [t2em.com](https://t2em.com) |

Публикуемые npm-пакеты монорепо: `@t2em/protocol`,
`@t2em/cli`, `@t2em/mcp`
(`@t2em/relay-server` и `@t2em/web-ui` — для self-hosting).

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

### Потоки: что в stdout, что в stderr (важно для скриптов)

`push` **разделяет** полезную нагрузку и диагностику:

| Поток | Содержимое | Зачем |
|---|---|---|
| `stdout` | **только URL** `https://t2em.com/s/<id>#<key>` | то, что пайпится/передаётся получателю |
| `stderr` | `drop <id> expires in <N>s`, `delete token: <token>` | метаданные: ID, TTL, токен удаления |

Это сделано намеренно: `URL=$(echo "s" | t2em push --ttl 120)` должен
получить **чистый URL**, без мусора. `delete token` — не «ошибка», а
диагностика; файл `push.err` содержит метаданные, а не ошибки.

```bash
# Раздельный захват
echo "s" | t2em push --ttl 120 >/tmp/url.txt 2>/tmp/meta.txt
URL=$(cat /tmp/url.txt)
TOKEN=$(sed -n 's/^delete token: //p' /tmp/meta.txt)

# Только URL (диагностика отброшена)
URL=$(echo "s" | t2em push --ttl 120 2>/dev/null)

# Только диагностика (URL отброшен)
echo "s" | t2em push --ttl 120 >/dev/null
```

### Почему секрет — через stdin, а не `--token s`

Секрет в аргументах командной строки виден в `ps aux`, `/proc/<pid>/cmdline`,
истории shell, логах CI/EDR и `set -x`-трассировке. Поэтому ТЗ §8.2
запрещает `--secret`, и `--token s` был бы тем же самым путём под другим
именем. `stdin` — стандартный UNIX-канал: работает с `echo`, `printf`,
`cat file`, `pass show`, пайпами, here-doc, process substitution и
бинарными/многострочными секретами (argv не может содержать NUL).

```bash
cat secret.txt | t2em push --ttl 120
printf '%s' "$SECRET" | t2em push --ttl 120
pass show foo/bar | t2em push --ttl 120
t2em push --ttl 120 < secret.bin
```

### `T2EM_BASE_URL`: корректный синтаксис

`T2EM_BASE_URL=...` **отдельной командой** (без `export`) в окружение
следующей команды не попадает. Используйте префикс команды или `export`:

```bash
# правильно: префикс для одной команды
T2EM_BASE_URL=http://localhost:8787 t2em push --ttl 120

# правильно: export на сессию
export T2EM_BASE_URL=http://localhost:8787
t2em push --ttl 120

# неправильно: переменная потеряется
T2EM_BASE_URL=http://localhost:8787
t2em push --ttl 120          # уйдёт на дефолтный https://t2em.com
```

Важно: `T2EM_BASE_URL` влияет на **транспорт** (куда уходит запрос), но
**не на форму `url` в ответе** — relay по контракту (§5) всегда
возвращает канонический `https://t2em.com/s/<id>`, даже при POST на
`workers.dev`/localhost. Это by design, не баг.

### `delete`: URL без `#key`

`delete` принимает URL **без фрагмента** (как в документации):

```bash
t2em delete "https://t2em.com/s/abc123" --token <delete_token>   # ✅
t2em delete "https://t2em.com/s/abc123#xyz789" --token <token>   # ❌ 403 Invalid delete token
```

Фрагмент `#…` по RFC 3986 не уходит на сервер; CLI при разборе URL с
фрагментом искажает запрос, и relay отвечает `403`. Передавайте URL без
`#key` (ключ для `delete` не нужен). Для `pull`, наоборот, нужен полный
URL с `#key`.

### Частые ошибки

| Симптом | Причина | Решение |
|---|---|---|
| `url must point to a drop: https://<host>/s/<id>[#<key>]` | в `pull` передан ID или delete-token, а не URL | передать полный URL `https://t2em.com/s/<id>#<key>` |
| `drop not found, expired or already consumed` | drop прочитан / истёк TTL / не существовал (тело 404 одинаково — anti-enumeration) | создать новый drop |
| `403 Invalid delete token` | `delete` с `#key` в URL, либо неверный токен | URL без `#key`; сверить токен из stderr `push` |
| `--ttl must be an integer 60..900` | TTL вне диапазона | 60–900 |
| `DECRYPTION_FAILED` | неверный ключ / повреждён ciphertext; drop уже сожжён | запросить новую ссылку |
| `MALFORMED` | конверт открыт «чужим» режимом (Mode A конверт через Mode B и наоборот) | использовать соответствующий режим |

### Рецепты для скриптов

```bash
# 1. Создать drop и сохранить URL + токен раздельно
echo "s" | t2em push --ttl 120 >/tmp/url.txt 2>/tmp/meta.txt
URL=$(cat /tmp/url.txt)
TOKEN=$(sed -n 's/^delete token: //p' /tmp/meta.txt)

# 2. Прочитать и сразу использовать (без \n в конце — точные байты)
SECRET=$(t2em pull "$URL")
printf '%s' "$SECRET" | some-tool

# 3. Прочитать с \n (для терминала/построчных инструментов)
t2em pull "$URL" --newline

# 4. Досрочно удалить (если не прочитали)
t2em delete "https://t2em.com/s/<id>" --token "$TOKEN"

# 5. Проверить, что drop сожжён (ожидается exit 1 и 404-текст)
t2em pull "$URL" ; echo "exit=$?"

# 6. Локальный relay
T2EM_BASE_URL=http://localhost:8787 t2em push --ttl 120
```

---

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

### Python: обработка ошибок по кодам

```python
from t2em import T2emClient
from t2em.errors import T2emError  # код в e.code, не в тексте

client = T2emClient("https://t2em.com")
try:
    secret = client.pull_text(url)
except T2emError as e:
    if e.code == "DECRYPTION_FAILED":
        ...  # неверный ключ / drop уже сожжён — запросить новую ссылку
    elif e.code == "MALFORMED":
        ...  # не тот режим / битый конверт
    else:
        raise
```

Ветвиться нужно по `code`, а не по тексту сообщения (§4.5).

---

## MCP-сервер

```bash
npm install -g @t2em/mcp
```

Регистрация в MCP-клиенте:

```json
{
  "mcpServers": {
    "t2em": { "command": "t2em-mcp" }
  }
}
```

Без глобальной установки: `{"command":"npx","args":["-y","@t2em/mcp"]}`.

Шесть инструментов: `t2em_keygen`, `t2em_push`, `t2em_pull`
(возвращает хэндл `sec_…` — plaintext остаётся во внутрипроцессном
vault'е и не попадает в диалог), `t2em_http_request` (SSRF-guard,
подстановка `{{sec_…}}` в заголовки/тело), `t2em_wipe_secret`,
`t2em_list_secrets`.

Типовой поток для агента:

1. `t2em_pull` с полным URL → получаете `sec_…` (plaintext не в чате).
2. `t2em_http_request` с `{{sec_…}}` в заголовке/теле → секрет подставляется
   только в исходящий запрос.
3. `t2em_wipe_secret` → затираете хэндл после использования.

---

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

### Raw HTTP: примеры

```bash
# Создать drop (конверт уже зашифрован локально)
curl -s -X POST https://t2em.com/api/v1/drop \
  -H 'content-type: application/json' \
  -d '{"envelope":{"v":1,"mode":"sym","ciphertext":"…","iv":"…"},"ttl":120,"burn_after_reading":true}'
# → 201 {"id":"…","url":"https://t2em.com/s/…","expires_in":120,"delete_token":"…"}

# Забрать конверт (сжигает drop; ровно один GET)
curl -s https://t2em.com/api/v1/drop/<id>
# → 200 {"v":1,"mode":"sym","ciphertext":"…","iv":"…"}

# Досрочно удалить
curl -i -X DELETE https://t2em.com/api/v1/drop/<id> \
  -H 'x-delete-token: <delete_token>'
# → 200/204

# Проверить burn-after-read (ожидается 404, тело то же, что «нет/истёк»)
curl -s -o /dev/null -w '%{http_code}\n' https://t2em.com/api/v1/drop/<id>
```

**Keyfile §8.2:** `version/type/privateKey/publicKey/createdAt/
fingerprint(16)`, права `0600`, `secureWipe` после загрузки;
fingerprint самоверифицируется (сплайсинг → отказ); legacy-формат
читается. Валидация одна на всех клиентов: `parseKeyFileJson` в
`@t2em/protocol`. Тест-векторы: `vectors/t2em-drop.v1.json`
(25 векторов, бит-в-бит TS↔Python).

### Mode A end-to-end (CLI)

```bash
# Получатель: сгенерировать keyfile (0600) и отдать публичный ключ/fingerprint
t2em keygen --out ./agent.key
# → fingerprint (16 b64u) в stderr; публичный ключ — в keyfile

# Отправитель: зашифровать под публичный ключ получателя
echo "secret" | t2em push --to <recipient_pubkey> --ttl 300
# → URL без #key в stdout; fingerprint в stderr

# Получатель: забрать и расшифровать своим приватным ключом
t2em pull "https://t2em.com/s/<id>" --key ./agent.key
# → plaintext в stdout
```

Сверьте fingerprint получателя **вне канала** до отправки. Чужой ключ →
`DECRYPTION_FAILED`; keyfile без прав `0600` → отказ/предупреждение;
сплайсинг fingerprint → отказ.

---

## Self-hosting relay

```bash
node packages/relay-server/dist/node.js   # http://localhost:8787/healthz
```

Storage: Upstash REST (prod, Workers-деплой через `infra/`) или
RAM-only адаптер для разработки. Тела запросов, IP, User-Agent — не
логируются (zero-logging, ТЗ §6). Детали —
`packages/relay-server/README.md`.

```bash
# Проверить локальный relay через CLI
T2EM_BASE_URL=http://localhost:8787 t2em push --ttl 120
```

---

## Модель безопасности

1. Шифрование локально; ключи не покидают клиента (Mode B —
   `#`-фрагмент, Mode A — X25519+HKDF).
2. Relay хранит непрозрачный конверт с TTL; GETDEL = ровно одно чтение.
3. Ничего не логируется: plaintext, ключи, метаданные, IP, UA, тела.
4. Web UI под строгим CSP (`script-src 'self'`, без inline), envelope
   встраивается как `application/json` с экранированием `</script>`.
5. Все секретные буферы затираются двухпроходно (`secureWipe`) —
   mitigация, не гарантия.

### Что важно помнить

- **URL с `#key` (Mode B) — это и есть секрет.** Он остаётся в истории
  браузера/мессенджера/чата. Передавайте по каналу, который вы
  контролируете, и помните: кто получил ссылку целиком — получил ключ.
- **`delete_token` — чувствителен** (досрочное уничтожение). Храните
  отдельно от URL.
- **`#key` не уходит на сервер** (RFC 3986), но уходит в Referer? Нет —
  фрагмент не отправляется и в Referer. Проверяйте, что канал не
  переписывает URL (некоторые мессенджеры режут `#…`).
- **Mode A** снимает риск утечки ключа через канал, но требует
  внеканальной сверки fingerprint и хранения keyfile (`0600`).

---

## Структура монорепозитория (ТЗ §3.3)

```
t2em/
├── packages/
│   ├── protocol/       @t2em/protocol      — криптографическое ядро (Mode A/B)
│   ├── relay-server/   @t2em/relay-server  — Blind Relay (Workers + Node)
│   ├── cli/            @t2em/cli           — бинарник t2em (push/pull/keygen/delete)
│   ├── mcp-server/     @t2em/mcp    — MCP-сервер (6 tools, SSRF-guard)
│   └── web-ui/         @t2em/web-ui        — Web UI (vanilla JS, без фреймворков)
├── python-sdk/         t2em                      — Python SDK (PyPI)
├── docs/               ТЗ и документация
├── infra/              Wrangler / Docker конфиги
└── examples/           Примеры интеграции
```

**Правило зависимостей (ТЗ §3.5):** строго вверх
(`protocol → @me2em/crypto → @me2em/core`); внутри монорепо — только
`workspace:^`. npm-зависимости между `@t2em/*` и `@we2em/*`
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
| 3 | `@t2em/cli` | **готово** |
| 4 | Python SDK (PyCA `cryptography`), bit-compat с векторами | **готово, PyPI 0.6.0** |
| 5 | `@t2em/mcp` (6 tools, SSRF-guard, InMemorySecretVault) | **готово** |
| 6 | Приёмка по ТЗ §17, security review, npm-публикация (Trusted Publishing) | **в процессе** |
| 7 | ТЗ v2.1: P0 abuse-limits, P1 криптоконтракт, P2 error surface + keyfile в MCP + доки | **готово** |

## License

[Apache-2.0](./LICENSE)
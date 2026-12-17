# Приёмочное тестирование t2em — авто-прогон + ручной остаток

Полный авто-прогон: **2026-12-17** дважды — на `5fa3efb` (до публикации) и на
`c823f3f` (после публикации npm `@t2em/*` 0.1.0 и PyPI `t2em` 0.6.1; результаты
совпали). Всё, что воспроизводимо без человека, прогоняется
скриптами; ниже — (1) чем покрыто и как повторить, (2) находки прогона,
(3) сокращённый список того, что осмысленно проверять вручную.

Формат отчёта о проблеме: **ID + фактический результат** (пример: «C8: exit=0,
ожидался 2»). ID сохранены от чек-листа v1.0 для трассируемости.

---

## 0. Окружение

```bash
node -v                                  # ≥ 22.6 (проверено на v24)
corepack enable && pnpm install --frozen-lockfile && pnpm -r build
alias t2em="$(pwd)/packages/cli/dist/main.js"
t2em --version                           # t2em 0.1.0 (protocol v1)
python3 -m pip install -e ./python-sdk   # для Python-скриптов (или PYTHONPATH)
# MCP-сервер: npx -y @t2em/mcp (или node packages/mcp-server/dist/main.js)
```

Всё дальнейшее — против прод-релея `https://t2em.com`; альтернативный хост —
`https://t2em-relay.siteup24.workers.dev` (воркер из `deploy.yml`;
голый `siteup24.workers.dev` не существует — исправлено 2026-12-17).

---

## 1. Авто-прогон — чем покрыто и как повторить

| Секция | Чем покрыто | Прогон 2026-12-17 |
|--------|-------------|-------------------|
| Unit-тесты | `pnpm test` (protocol 61, cli 29, mcp 64, web-ui 21, relay 48+5 live-skip) | ✅ 223 passed |
| E3 (Python unit) | `pytest python-sdk -q` (включая бит-совместимость с векторами) | ✅ 75 passed |
| B1–B10 (HTTP API) | `bash docs/manual-tests/run_battery.sh` — curl-лестница 401/403/200/404/405, health, security-заголовки | ✅ |
| C1–C18 (CLI) | тот же скрипт: keygen/push/pull/delete, Mode A, TTL-границы, коды выхода, C16 на `t2em-relay.siteup24.workers.dev` | ✅ 47/47 |
| D1/D2 (Node live) | `node docs/manual-tests/js/mode_b_live.mjs` (15 PASS), `node docs/manual-tests/js/mode_a_live.mjs` (8 PASS) | ✅ |
| D4/E2 (alt host) | те же D1/D2/E1-скрипты с аргументом `https://t2em-relay.siteup24.workers.dev` | ✅ 15+8+12 (после фикса sdk_live — находка 5) |
| D3 (векторы) | `node docs/manual-tests/js/vectors_check.mjs` — 25 векторов + Ed25519/sender/key-schedule/fingerprint-пины (скрипт переписан 2026-12-17 под расширенный набор v2.1) | ✅ все |
| E1/E5 (SDK live) | `python3 docs/manual-tests/py/sdk_live.py` — 12 PASS (Mode B/A, 404-повтор, чужой ключ, delete 403/200, keyfile 0600); zero-uuid → `HttpError 404` | ✅ |
| F1–F11, I3, I15–I17 (MCP) | stdio-харнесс: JSON-RPC initialize → tools/list → tools/call; 6 тулов, vault-хэндлы, postman-echo-подстановка `{{sec_…}}`, SSRF-негативы (http/169.254/credentials), wipe, `keyfile_path`, сплайснутый keyfile, zero-logging | ✅ 18/18 |
| G1–G3 (кросс TS↔PY) | TS push → PY pull, PY push → TS pull, Mode A PY→CLI; keyfile-форматы взаимозаменяемы в обе стороны | ✅ |
| I4–I14 (формат keyfile, cross-mode, `--newline`) | батарея + кросс-скрипт: поля §8.2, сплайсинг fingerprint → отказ, legacy-формат, MALFORMED обе стороны (TS и PY), DECRYPTION_FAILED, байт-точный `--newline` | ✅ |
| H1/H2/H3/H5/H6 | права 0600; секрет отсутствует в stderr и в git; `Cache-Control: no-store`; leak-проба; `pnpm audit --prod --audit-level high` → «No known vulnerabilities» | ✅ |
| I18 (abuse-лимит) | 70 параллельных POST /api/v1/drop → `429` с `x-ratelimit-limit: 30`, `x-ratelimit-remaining: 0`, `retry-after: 7` | ✅ |
| Релиз-смоук | чистые окружения: `npm i -g @t2em/cli && t2em --version`; `npm view @t2em/{cli,mcp,protocol} version`; `pip install t2em==0.6.1` + `import t2em` | ✅ npm 0.1.0 ×3, `t2em 0.1.0 (protocol v1)`, PyPI 0.6.1 |
| A3–A11 (Web UI) | headless-браузер (agent-browser): создание (ключ в `#`), чтение ровно один раз + Copy, reload → «Link not found», ссылка без якоря → «Missing decryption key», секрет отсутствует в DOM/localStorage/sessionStorage/cookies, TTL-истечение, досрочное уничтожение, zero-uuid, гонка двух вкладок (ровно одна читает), мобильный вьюпорт | ✅ 11/12 |

Скрипт CLI-батареи (`run_battery.sh`) лежит в `docs/manual-tests/` и запускается
из корня репо; MCP-харнесс — `node docs/manual-tests/js/mcp_harness.mjs`.

---

## 2. Находки авто-прогона 2026-12-17

1. **Мёртвый альтернативный хост.** `siteup24.workers.dev` не существует (нет
   A-записи); актуальный хост воркера — `t2em-relay.siteup24.workers.dev`
   (health 200, полный цикл C16 прошёл). Все упоминания в этом доке исправлены.
2. **D3-скрипт устарел.** Чек-лист «6/6 векторов» относился к набору v1.0; файл
   `vectors/t2em-drop.v1.json` вырос до 25 векторов (v2.1 fix #23: neg-*/cross-*,
   b64u-плейнтексты). `vectors_check.mjs` переписан под полный набор и зеркалит
   `packages/protocol/test/vectors.test.ts`.
3. **A1: единственный внешний запрос** — `static.cloudflareinsights.com`
   (Cloudflare Web Analytics, автоинъекция на стороне CF). Продуктовый код
   внешних запросов не делает. Решение за владельцем: отключить Web Analytics
   в CF-дашборде (если «ни одного внешнего домена» — требование) или признать
   бекон допустимым и оставить пункт как is.
4. **I18 уточнение:** при берсте часть запросов отваливается структурной
   валидацией 400 ДО лимитера (нужен валидный конверт); для чистого замера
   брать конверт из `packDropSym` (см. скрипт батареи).
5. **sdk_live.py на альт-хосте.** Ассерт формы url ожидал `BASE/s/…`, а релей
   по контракту всегда возвращает канонический `https://t2em.com/s/<id>`
   (§5, даже при POST на workers.dev). Скрипт исправлен на проверку
   канонического url; E1 на альт-хосте теперь 12/12, на t2em.com — без
   регрессии. Это баг тест-скрипта, не продукта.

---

## 3. Что осмысленно проверять вручную

Авто-прогон покрыл практически всё; человеком проверяется только то, что
требует его окружения, аккаунтов или глаз:

| ID | Шаг | Ожидание |
|----|-----|----------|
| A1 | Открыть `https://t2em.com` с включённым DevTools → Network | запросы только к t2em.com; **сейчас: бекон `static.cloudflareinsights.com`** — принять решение (см. находку 3) |
| A2 | DevTools → Console | нет ошибок CSP / mixed content (авто-прогон не читает консоль живого браузера) |
| A12 | Открыть сайт на реальном телефоне | UI читабелен, кнопки доступны пальцем (эмуляция вьюпорта — не то же самое) |
| H4 | Консоль Upstash → DBSIZE после всех тестов | 0 (все drop потреблены/удалены/истекли) — требует доступа к Upstash |

Всё остальное (B, C, D, E, F, G, I-секции) — прогоните скриптами из раздела 1:
это быстрее и детерминированнее ручного тыканья.

---

## Приложение. Контракт, на который опирается чек-лист

- TTL-клип: **60..900 c** (меньше/больше → отказ на входе).
- Envelope v1: `{v:1, mode:'sym'|'x25519', ciphertext, iv[, ephemeralPubKey]}`, base64url **без паддинга**.
- POST `/api/v1/drop` → **201** `{id, url, expires_in, delete_token}`; `url` канонический: `https://t2em.com/s/<id>` (даже при POST на workers.dev — так задумано).
- Браузерный GET `/s/:id` **потребляет** drop: 200 text/html со встроенным конвертом (`<script type="application/json" id="t2em-envelope">`), повтор — 404.
- DELETE `/api/v1/drop/:id` c `x-delete-token`: 401 нет токена / 403 неверный / 200 удалён / далее 404.
- Abuse-лимит: `429` + `x-ratelimit-limit: 30` + `retry-after` (§5.1).
- HKDF info (freeze §4.5): `me2em/crypto/v1/t2em-drop`; salt Mode A = `eph_pub || recipient_pub`.
- Fingerprint: `base64url(sha256(pubkey))[0..16]` — 16 символов, 96 бит (§4.2.1, ТЗ v2.1).
- MCP-тулы (ровно 6): `t2em_keygen`, `t2em_push`, `t2em_pull`, `t2em_http_request`, `t2em_wipe_secret`, `t2em_list_secrets`; подключение: `{ "command": "npx", "args": ["-y", "@t2em/mcp"] }`.
- Источник истины по API: `docs/TZ_t2em.md` §5, §8.2–§8.4; векторы: `vectors/t2em-drop.v1.json` (25 векторов + пины).

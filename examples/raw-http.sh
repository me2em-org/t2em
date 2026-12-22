#!/usr/bin/env bash
# examples/raw-http.sh — HTTP-поверхность relay через curl (без CLI/SDK).
#
# Демонстрирует: POST /api/v1/drop, GET /s/:id (сжигает; JSON и с
# Accept: application/json, и без него), DELETE с x-delete-token,
# 404 anti-enumeration, 429 Retry-After (если попадём).
#
# Шифрование здесь НЕ делается: скрипт шлёт заранее заданный конверт,
# чтобы показать форму запросов. Для реального секрета используйте CLI/SDK.
#
# Запуск:
#   ./raw-http.sh
#   BASE=http://localhost:8787 ./raw-http.sh

set -u -o pipefail

BASE="${BASE:-https://t2em.com}"
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL %s — %s\n' "$1" "${2:-}"; }
note() { printf '  --   %s\n' "$1"; }

req() { # method path [curl args...]
  local m="$1" p="$2"; shift 2
  curl -sS -o /tmp/t2em_body -w '%{http_code}' -X "$m" "$BASE$p" "$@"
}

echo "== raw HTTP against $BASE =="

# 1. POST /api/v1/drop с фиктивным конвертом (форма запроса)
#    Валидный base64url-конверт не нужен для проверки HTTP-поверхности:
#    relay хранит непрозрачный JSON. Но чтобы пройти валидацию формы,
#    используем корректные по длине поля (iv 12B, ct >= 16B).
IV=$(printf '0%.0s' {1..12} | base64 | tr -d '\n' | tr '+/' '-_' | tr -d '=')
CT=$(printf '0%.0s' {1..64} | base64 | tr -d '\n' | tr '+/' '-_' | tr -d '=')
BODY=$(printf '{"envelope":{"v":1,"mode":"sym","ciphertext":"%s","iv":"%s"},"ttl":120,"burn_after_reading":true}' "$CT" "$IV")

CODE=$(req POST /api/v1/drop -H 'content-type: application/json' -d "$BODY")
if [ "$CODE" = "201" ]; then
  ok "POST /api/v1/drop -> 201"
  ID=$(sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /tmp/t2em_body | head -n1)
  TOKEN=$(sed -n 's/.*"delete_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /tmp/t2em_body | head -n1)
  URL=$(sed -n 's/.*"url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /tmp/t2em_body | head -n1)
  [ -n "$ID" ] && ok "id in response" || bad "id in response"
  [ -n "$TOKEN" ] && ok "delete_token in response" || bad "delete_token in response"
  case "$URL" in https://*/s/*) ok "url is canonical https://<host>/s/<id>" ;; *) bad "url shape" "$URL" ;; esac
else
  bad "POST /api/v1/drop" "HTTP $CODE: $(cat /tmp/t2em_body)"
  exit 1
fi

# 2. GET /s/:id с Accept: application/json — забирает конверт и сжигает drop
CODE=$(req GET "/s/$ID" -H 'Accept: application/json')
RB=$(cat /tmp/t2em_body)
if [ "$CODE" = "200" ] && printf '%s' "$RB" | grep -q '"envelope"'; then
  ok 'GET /s/:id (Accept: json) -> 200 {"envelope":{…}}'
else
  bad "GET envelope" "HTTP $CODE: $RB"
fi

# 3. Повторный GET -> 404, тело то же, что у «никогда не существовал» (anti-enumeration)
CODE1=$(req GET "/s/$ID" -H 'Accept: application/json'); BODY1=$(cat /tmp/t2em_body)
CODE2=$(req GET "/s/00000000-0000-4000-8000-000000000000" -H 'Accept: application/json'); BODY2=$(cat /tmp/t2em_body)
if [ "$CODE1" = "404" ] && [ "$CODE2" = "404" ]; then
  ok "burned and missing both -> 404"
  if [ "$BODY1" = "$BODY2" ]; then ok "404 bodies identical (anti-enumeration)"; else bad "404 bodies differ" "enumeration leak"; fi
else
  bad "404 checks" "burned=$CODE1 missing=$CODE2"
fi

# 4. DELETE с неверным токеном -> 403
CODE=$(req DELETE "/api/v1/drop/$ID" -H 'x-delete-token: wrong-token')
[ "$CODE" = "403" ] && ok "DELETE wrong token -> 403" || note "DELETE wrong token -> HTTP $CODE"

# 5. Новый drop -> DELETE с верным токеном (без #key)
CODE=$(req POST /api/v1/drop -H 'content-type: application/json' -d "$BODY")
ID2=$(sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /tmp/t2em_body | head -n1)
TOKEN2=$(sed -n 's/.*"delete_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /tmp/t2em_body | head -n1)
CODE=$(req DELETE "/api/v1/drop/$ID2" -H "x-delete-token: $TOKEN2")
case "$CODE" in 200|204) ok "DELETE valid token -> $CODE" ;; *) bad "DELETE valid token" "HTTP $CODE" ;; esac

# 6. GET /s/:id БЕЗ Accept -> тоже JSON-конверт
#    (HTML-страница отдаётся только с Accept: text/html — браузерам)
CODE=$(req POST /api/v1/drop -H 'content-type: application/json' -d "$BODY")
ID3=$(sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /tmp/t2em_body | head -n1)
CODE=$(curl -sS -o /tmp/t2em_body -w '%{http_code}' "$BASE/s/$ID3")
if [ "$CODE" = "200" ]; then ok "GET /s/:id (no Accept) -> 200 JSON too"; else bad "GET /s/:id (no Accept)" "HTTP $CODE"; fi
case "$(cat /tmp/t2em_body)" in *'"envelope"'*) ok "no-Accept response is the same wrapped JSON" ;; *) note "no-Accept body is not envelope JSON" ;; esac

# 7. 429 / Retry-After (если попадём под rate limit — не считаем ошибкой)
CODE=$(req POST /api/v1/drop -H 'content-type: application/json' -d "$BODY")
if [ "$CODE" = "429" ]; then
  RA=$(curl -sS -D - -o /dev/null -X POST "$BASE/api/v1/drop" -H 'content-type: application/json' -d "$BODY" | sed -n 's/^[Rr]etry-[Aa]fter:[[:space:]]*//p' | tr -d '\r')
  [ -n "$RA" ] && ok "429 with Retry-After=$RA" || bad "429 without Retry-After"
else
  note "no 429 in this run (rate limit not hit)"
fi

echo
echo "== result: PASS=$PASS FAIL=$FAIL =="
[ "$FAIL" -eq 0 ]
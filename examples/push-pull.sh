#!/usr/bin/env bash
# examples/push-pull.sh — Mode B end-to-end через CLI (@t2em/cli).
#
# Покрывает: push → pull → burn-after-read → delete (без #key) → негативные кейсы.
# Требования: Node >= 22.6, npx (или глобальный `t2em`).
#
# Запуск:
#   ./push-pull.sh
#   T2EM_VERBOSE=1 ./push-pull.sh          # печатать URL/токены (для отладки)
#   T2EM_BASE_URL=http://localhost:8787 ./push-pull.sh
#
# Вывод по умолчанию обезличен: только статусы и коды выхода.
# Секреты и полные URL не печатаются — безопасно прикладывать к отчётам.

set -u -o pipefail

T2EM="${T2EM_BIN:-npx @t2em/cli}"
TTL="${TTL:-120}"
SECRET="${SECRET:-test-secret-$(date +%s)}"
VERBOSE="${T2EM_VERBOSE:-0}"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL %s — %s\n' "$1" "${2:-}"; }
note() { printf '  --   %s\n' "$1"; }

# Захват push: URL -> stdout, метаданные -> stderr (контракт CLI).
push_and_capture() {
  local out err
  out=$(mktemp); err=$(mktemp)
  printf '%s' "$SECRET" | $T2EM push --ttl "$TTL" >"$out" 2>"$err"
  local rc=$?
  URL=$(cat "$out")
  META=$(cat "$err")
  rm -f "$out" "$err"
  return $rc
}

echo "== Mode B: push -> pull -> burn -> delete =="

# 1. push
if push_and_capture; then ok "push (exit 0)"; else bad "push" "exit=$?"; exit 1; fi

if [ "$VERBOSE" = "1" ]; then
  note "URL=$URL"
  note "META=$META"
else
  case "$URL" in
    https://*/s/*#*) ok "url shape: https://<host>/s/<id>#<key>" ;;
    *) bad "url shape" "unexpected: ${URL%%#*}…" ;;
  esac
  case "$META" in
    *"delete token:"*) ok "delete token in stderr" ;;
    *) bad "delete token in stderr" "missing" ;;
  esac
fi

ID=$(printf '%s' "$URL" | sed -E 's#https?://[^/]+/s/([^#]+).*#\1#')
TOKEN=$(printf '%s\n' "$META" | sed -n 's/^delete token: //p')
[ -n "$ID" ]    && ok "id extracted"    || bad "id extracted"
[ -n "$TOKEN" ] && ok "token extracted" || bad "token extracted"

# 2. pull (единственное чтение)
GOT=$($T2EM pull "$URL" 2>/dev/null); rc=$?
if [ $rc -eq 0 ] && [ "$GOT" = "$SECRET" ]; then
  ok "pull returned the secret (exit 0)"
else
  bad "pull" "exit=$rc len=${#GOT}"
fi

# 3. burn-after-read: повторный pull должен упасть
SECOND=$($T2EM pull "$URL" 2>&1 >/dev/null); rc=$?
if [ $rc -eq 1 ]; then
  case "$SECOND" in
    *"not found"*|*"expired"*|*"consumed"*) ok "burn-after-read (exit 1, 404 text)" ;;
    *) bad "burn-after-read" "unexpected: $SECOND" ;;
  esac
else
  bad "burn-after-read" "exit=$rc (expected 1)"
fi

# 4. delete URL с #key -> 403 (известное поведение CLI); без #key -> успех
echo
echo "== delete: with/without fragment =="

# 4a. с фрагментом (новый drop, чтобы не зависеть от предыдущего)
push_and_capture
ID2=$(printf '%s' "$URL" | sed -E 's#https?://[^/]+/s/([^#]+).*#\1#')
TOKEN2=$(printf '%s\n' "$META" | sed -n 's/^delete token: //p')
OUT=$($T2EM delete "$URL" --token "$TOKEN2" 2>&1 >/dev/null); rc=$?
if [ $rc -ne 0 ]; then
  case "$OUT" in
    *"Invalid delete token"*|*"403"*) ok "delete with #fragment -> 403 (known CLI issue)" ;;
    *) note "delete with #fragment: exit=$rc ($OUT)" ;;
  esac
else
  note "delete with #fragment unexpectedly succeeded (issue may be fixed)"
fi

# 4b. без фрагмента -> успех
OUT=$($T2EM delete "https://t2em.com/s/$ID2" --token "$TOKEN2" 2>&1 >/dev/null); rc=$?
if [ $rc -eq 0 ]; then ok "delete without #fragment -> destroyed"; else bad "delete without #fragment" "exit=$rc $OUT"; fi

# 5. негативные кейсы
echo
echo "== negative cases =="

# 5a. TTL вне диапазона
OUT=$(printf 'x' | $T2EM push --ttl 30 2>&1 >/dev/null); rc=$?
if [ $rc -eq 2 ]; then ok "push --ttl 30 -> exit 2"; else bad "push --ttl 30" "exit=$rc"; fi

# 5b. pull без #key
push_and_capture
NOFRAG="${URL%%#*}"
OUT=$($T2EM pull "$NOFRAG" 2>&1 >/dev/null); rc=$?
if [ $rc -ne 0 ]; then ok "pull without #key -> exit $rc"; else bad "pull without #key" "unexpected success"; fi

# 5c. pull с неверным #key
BADKEY="${URL%#*}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
OUT=$($T2EM pull "$BADKEY" 2>&1 >/dev/null); rc=$?
if [ $rc -ne 0 ]; then ok "pull with wrong #key -> exit $rc"; else bad "pull with wrong #key" "unexpected success"; fi

# 5d. pull с ID вместо URL (частая ошибка)
OUT=$($T2EM pull "$ID" 2>&1 >/dev/null); rc=$?
if [ $rc -ne 0 ]; then ok "pull with bare id -> exit $rc"; else bad "pull with bare id" "unexpected success"; fi

# Уборка: удалить оставшиеся drop'ы (если не прочитаны)
$T2EM delete "https://t2em.com/s/$ID2" --token "$TOKEN2" >/dev/null 2>&1 || true

echo
echo "== result: PASS=$PASS FAIL=$FAIL =="
[ "$FAIL" -eq 0 ]
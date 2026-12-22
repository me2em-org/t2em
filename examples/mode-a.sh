#!/usr/bin/env bash
# examples/mode-a.sh — Mode A (X25519) end-to-end через CLI.
#
# Покрывает: keygen (0600) → push --to → pull --key → негативные кейсы
# (чужой ключ, keyfile без 0600, сплайсинг fingerprint).
#
# Запуск:
#   ./mode-a.sh
#   T2EM_VERBOSE=1 ./mode-a.sh
#
# Keyfile'ы создаются во временном каталоге и удаляются на выходе.

set -u -o pipefail

T2EM="${T2EM_BIN:-npx @t2em/cli}"
TTL="${TTL:-120}"
SECRET="${SECRET:-test-secret-a-$(date +%s)}"
VERBOSE="${T2EM_VERBOSE:-0}"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL %s — %s\n' "$1" "${2:-}"; }
note() { printf '  --   %s\n' "$1"; }

echo "== Mode A: keygen -> push --to -> pull --key =="

# 1. keygen получателя
KEY="$WORK/recipient.key"
ERR=$($T2EM keygen --out "$KEY" 2>&1 >/dev/null); rc=$?
if [ $rc -eq 0 ] && [ -f "$KEY" ]; then ok "keygen (exit 0)"; else bad "keygen" "exit=$rc $ERR"; exit 1; fi

PERMS=$(stat -c '%a' "$KEY" 2>/dev/null || stat -f '%Lp' "$KEY" 2>/dev/null)
if [ "$PERMS" = "600" ]; then ok "keyfile perms 0600"; else bad "keyfile perms" "got $PERMS"; fi

# Публичный ключ: либо в самом keyfile, либо выводится keygen'ом (см. §8.2).
PUB=$(printf '%s\n' "$ERR" | sed -n 's/^public key: //p' | head -n1)
if [ -z "$PUB" ]; then
  # fallback: прочитать из JSON keyfile
  PUB=$(sed -n 's/.*"publicKey"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$KEY" | head -n1)
fi
[ -n "$PUB" ] && ok "public key available" || bad "public key" "not found in keygen output/keyfile"

FPR=$(printf '%s\n' "$ERR" | sed -n 's/^fingerprint: //p' | head -n1)
[ -n "$FPR" ] && ok "fingerprint on stderr" || note "fingerprint not printed by keygen"

if [ "$VERBOSE" = "1" ]; then note "PUB=$PUB"; note "FPR=$FPR"; fi

# 2. push --to <pub>
OUT=$WORK/push.out; ERR=$WORK/push.err
printf '%s' "$SECRET" | $T2EM push --to "$PUB" --ttl "$TTL" >"$OUT" 2>"$ERR"; rc=$?
if [ $rc -eq 0 ]; then ok "push --to (exit 0)"; else bad "push --to" "exit=$rc $(cat "$ERR")"; exit 1; fi

URL=$(cat "$OUT")
case "$URL" in
  https://*/s/*#*) bad "Mode A url must NOT carry #key" "got ${URL%%#*}…" ;;
  https://*/s/*)   ok "Mode A url has no #key" ;;
  *)               bad "Mode A url shape" "unexpected" ;;
esac

# 3. pull --key (успех)
GOT=$($T2EM pull "$URL" --key "$KEY" 2>/dev/null); rc=$?
if [ $rc -eq 0 ] && [ "$GOT" = "$SECRET" ]; then
  ok "pull --key returned the secret"
else
  bad "pull --key" "exit=$rc len=${#GOT}"
fi

# 4. негатив: чужой ключ (drop уже сожжён, поэтому создаём новый)
printf '%s' "$SECRET" | $T2EM push --to "$PUB" --ttl "$TTL" >"$OUT" 2>"$ERR" || exit 1
URL2=$(cat "$OUT")
OTHER="$WORK/other.key"
$T2EM keygen --out "$OTHER" >/dev/null 2>&1
OUT2=$($T2EM pull "$URL2" --key "$OTHER" 2>&1 >/dev/null); rc=$?
if [ $rc -ne 0 ]; then ok "pull with wrong key -> exit $rc"; else bad "pull with wrong key" "unexpected success"; fi

# 5. негатив: keyfile без 0600 (новый drop)
printf '%s' "$SECRET" | $T2EM push --to "$PUB" --ttl "$TTL" >"$OUT" 2>"$ERR" || exit 1
URL3=$(cat "$OUT")
chmod 644 "$KEY"
OUT3=$($T2EM pull "$URL3" --key "$KEY" 2>&1 >/dev/null); rc=$?
if [ $rc -ne 0 ]; then ok "keyfile without 0600 -> exit $rc"; else note "keyfile without 0600 accepted (check policy)"; fi
chmod 600 "$KEY"

# 6. негатив: сплайсинг fingerprint в keyfile (если fingerprint есть в файле)
if grep -q '"fingerprint"' "$KEY" 2>/dev/null; then
  SPLICED="$WORK/spliced.key"
  sed 's/"fingerprint"[[:space:]]*:[[:space:]]*"[^"]*"/"fingerprint":"AAAAAAAAAAAAAAAA"/' "$KEY" > "$SPLICED"
  chmod 600 "$SPLICED"
  printf '%s' "$SECRET" | $T2EM push --to "$PUB" --ttl "$TTL" >"$OUT" 2>"$ERR" || exit 1
  URL4=$(cat "$OUT")
  OUT4=$($T2EM pull "$URL4" --key "$SPLICED" 2>&1 >/dev/null); rc=$?
  if [ $rc -ne 0 ]; then ok "spliced fingerprint -> exit $rc (self-verify refused)"; else bad "spliced fingerprint" "unexpected success"; fi
else
  note "no fingerprint field in keyfile — splicing test skipped"
fi

# 7. негатив: Mode A URL через Mode B pull (без --key)
printf '%s' "$SECRET" | $T2EM push --to "$PUB" --ttl "$TTL" >"$OUT" 2>"$ERR" || exit 1
URL5=$(cat "$OUT")
OUT5=$($T2EM pull "$URL5" 2>&1 >/dev/null); rc=$?
if [ $rc -ne 0 ]; then ok "Mode A url via Mode B pull -> exit $rc"; else bad "Mode A url via Mode B pull" "unexpected success"; fi

echo
echo "== result: PASS=$PASS FAIL=$FAIL =="
[ "$FAIL" -eq 0 ]
#!/usr/bin/env bash
# Приёмочная батарея CLI+API (секции B, C, H, I из MANUAL_TESTS.md).
# Запуск из корня репо после `pnpm -r build`:
#   bash docs/manual-tests/run_battery.sh
# Печатает "PASS <id>" / "FAIL <id>: detail" и итоговые счётчики.
# Внешние эффекты: создаёт drop'ы на https://t2em.com (TTL 60..300,
# удаляет после использования; ~15 POST за прогон — в пределах abuse-лимита).
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
T2EM="node $REPO/packages/cli/dist/main.js"
W=/tmp/t2em-acc
rm -rf "$W" && mkdir -p "$W" && cd "$W" || exit 1
O=$W/out; E=$W/err
PASS=0; FAIL=0; FAILED_IDS=""
ok(){ PASS=$((PASS+1)); echo "PASS $1"; }
bad(){ FAIL=$((FAIL+1)); FAILED_IDS="$FAILED_IDS $1"; echo "FAIL $1: $2"; }
rand(){ python3 -c "import secrets;print(secrets.token_urlsafe(12))"; }

# ---------- C1/C2 ----------
$T2EM --help >"$O" 2>"$E"; rc=$?
grep -q "Usage:" "$O" && [ $rc -eq 0 ] && ok C1 || bad C1 "rc=$rc"
v=$($T2EM --version 2>"$E"); rc=$?
[ "$v" = "t2em 0.1.0 (protocol v1)" ] && [ $rc -eq 0 ] && ok C2 || bad C2 "got: $v"

# ---------- C3 keygen + I4 keyfile format ----------
$T2EM keygen --out "$W/agent.key" >"$W/pub.raw" 2>"$E"; rc=$?
PUB=$(cat "$W/pub.raw")
[ $rc -eq 0 ] && [ "$(wc -c <"$W/pub.raw")" -eq 43 ] && ok "C3a-pubkey-43B" || bad "C3a-pubkey-43B" "rc=$rc len=$(wc -c <"$W/pub.raw")"
grep -qE "fingerprint: [A-Za-z0-9_-]{16}" "$E" && ok "C3b-fingerprint" || bad "C3b-fingerprint" "$(cat "$E")"
FP=$(grep -oE "[A-Za-z0-9_-]{16}" <<<"$(grep fingerprint "$E")")
[ "$(stat -c %a "$W/agent.key")" = "600" ] && ok "C3c-0600" || bad "C3c-0600" "$(stat -c %a "$W/agent.key")"
$T2EM keygen --out "$W/keyB.key" >"$W/pubB.raw" 2>/dev/null
PUB_B=$(cat "$W/pubB.raw")
python3 - "$W/agent.key" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
assert d.get("version")==1 and d.get("type")=="x25519", d.keys()
assert d.get("privateKey") and d.get("publicKey")
assert "createdAt" in d and len(d.get("fingerprint",""))==16
print("ok")
PY
[ $? -eq 0 ] && ok "I4-keyfile-fields" || bad "I4-keyfile-fields" "fields check"

# ---------- helper: mode B push ----------
mbpush(){ local s="$1" ttl="${2:-120}"; printf '%s' "$s" | $T2EM push --ttl "$ttl" >"$O" 2>"$E"; echo "rc=$?"; }
grab(){ URL=$(sed -n '1p' "$O"); ID=$(basename "${URL%%#*}"); TOKEN=$(grep -oE "delete token: [A-Za-z0-9_-]+" "$E" | awk '{print $3}'); }

# ---------- C4/C5/C6 + H2/H3 ----------
S1="секрет-123"
r=$(mbpush "$S1" 120); [ "$r" = "rc=0" ] && ok C4 || bad C4 "$r $(tail -c200 "$E")"
grab
case "$URL" in https://t2em.com/s/*#*) ok "C4b-url-shape";; *) bad "C4b-url-shape" "$URL";; esac
[ -n "$TOKEN" ] && ok "C4c-delete-token" || bad "C4c-delete-token" "no token"
grep -q "$S1" "$E" && bad "H2-secret-in-stderr" "leak" || ok "H2-secret-in-stderr"
$T2EM pull "$URL" >"$W/pl.raw" 2>"$E"; rc=$?
printf '%s' "$S1" | cmp -s - "$W/pl.raw" && [ $rc -eq 0 ] && ok "C5-pull-bytes" || bad "C5-pull-bytes" "rc=$rc bytes=$(wc -c <"$W/pl.raw")"
$T2EM pull "$URL" >"$O" 2>"$E"; rc=$?
[ $rc -eq 1 ] && grep -q "drop not found" "$E" && ok C6 || bad C6 "rc=$rc $(cat "$E")"
CC=$(curl -s -D - -o /dev/null "https://t2em.com/s/$ID" | grep -i "cache-control" | head -1)
grep -qi "no-store" <<<"$CC" && ok "H3-no-store" || bad "H3-no-store" "$CC"

# ---------- I11/I12 byte exact ----------
r=$(mbpush "abc" 120); grab
$T2EM pull "$URL" >"$W/o" 2>/dev/null; [ "$(wc -c <"$W/o")" -eq 3 ] && ok "I11-no-newline" || bad "I11-no-newline" "$(wc -c <"$W/o")"
r=$(mbpush "abc" 120); grab
$T2EM pull "$URL" --newline >"$W/o" 2>/dev/null; rc=$?
[ $rc -eq 0 ] && [ "$(wc -c <"$W/o")" -eq 4 ] && ok "I12-newline" || bad "I12-newline" "rc=$rc $(wc -c <"$W/o")"
$T2EM pull "$URL" --newline --newline >/dev/null 2>"$E"; rc=$?
[ $rc -eq 2 ] && ok "I12b-double-flag" || bad "I12b-double-flag" "rc=$rc"

# ---------- C7-C10 Mode A ----------
S2="mode-a-$(rand)"
printf '%s' "$S2" | $T2EM push --to "$PUB" --ttl 120 >"$O" 2>"$E"; rc=$?
URL_A=$(cat "$O")
[ $rc -eq 0 ] && case "$URL_A" in https://t2em.com/s/*) [[ "$URL_A" != *"#"* ]] && ok "C7-url-no-frag";; *) bad "C7-url-no-frag" "$URL_A";; esac
grep -q "fingerprint: $FP" "$E" && ok "C7b-fp-match" || bad "C7b-fp-match" "$(grep fingerprint "$E") vs $FP"
$T2EM pull "$URL_A" --key "$W/agent.key" >"$W/o" 2>"$E"; rc=$?
printf '%s' "$S2" | cmp -s - "$W/o" && [ $rc -eq 0 ] && ok C8 || bad C8 "rc=$rc"
$T2EM pull "$URL_A" >/dev/null 2>"$E"; rc=$?
[ $rc -eq 2 ] && grep -q "Mode B url with #fragment or --key" "$E" && ok C9 || bad C9 "rc=$rc $(cat "$E")"
r=$(mbpush "throwaway" 60); grab
$T2EM pull "$URL#frag" --key "$W/agent.key" >/dev/null 2>"$E"; rc=$?
[ $rc -eq 2 ] && grep -q "mutually exclusive" "$E" && ok C10 || bad C10 "rc=$rc $(cat "$E")"
$T2EM delete "$URL" --token "$TOKEN" >/dev/null 2>&1

# ---------- B-block ----------
r=$(mbpush "b-block-$(rand)" 300); grab
c=$(curl -s -o /dev/null -w "%{http_code}" -X DELETE "https://t2em.com/api/v1/drop/$ID")
[ "$c" = "401" ] && ok B4 || bad B4 "$c"
c=$(curl -s -o /dev/null -w "%{http_code}" -X DELETE -H "x-delete-token: $(printf 'f%.0s' {1..64})" "https://t2em.com/api/v1/drop/$ID")
[ "$c" = "403" ] && ok B5 || bad B5 "$c"
c=$(curl -s -o /dev/null -w "%{http_code}" -X DELETE -H "x-delete-token: $TOKEN" "https://t2em.com/api/v1/drop/$ID")
[ "$c" = "200" ] && ok B6 || bad B6 "$c"
c=$(curl -s -o /dev/null -w "%{http_code}" "https://t2em.com/api/v1/drop/$ID")
[ "$c" = "404" ] && ok B7 || bad B7 "$c"
c=$(curl -s -o /dev/null -w "%{http_code}" "https://t2em.com/api/v1/drop/00000000-0000-0000-0000-000000000000")
[ "$c" = "404" ] && ok B8 || bad B8 "$c"
c=$(curl -s -o /dev/null -w "%{http_code}" -X PUT "https://t2em.com/api/v1/drop/$ID")
{ [ "$c" = "404" ] || [ "$c" = "405" ]; } && ok B9 || bad B9 "$c"
HB=$(curl -s https://t2em.com/health); rc=$?
[ $rc -eq 0 ] && [ -n "$HB" ] && ok "B1-health: $HB" || bad B1 "rc=$rc"
SEC=$(curl -sI https://t2em.com/)
grep -qi "default-src 'none'" <<<"$SEC" && grep -qi "script-src 'self'" <<<"$SEC" && ! grep -qi "unsafe-inline" <<<"$(grep -i script-src <<<"$SEC")" && ok B2 || bad B2 "headers"

# ---------- C11/C12 delete ----------
r=$(mbpush "del-ok-$(rand)" 120); grab
$T2EM delete "$URL" --token "$TOKEN" >/dev/null 2>"$E"; rc=$?
[ $rc -eq 0 ] && ok C11 || bad C11 "rc=$rc"
$T2EM pull "$URL" >/dev/null 2>&1; [ $? -eq 1 ] && ok "C11b-gone" || bad "C11b-gone" "still there"
r=$(mbpush "del-bad-$(rand)" 120); grab
$T2EM delete "$URL" --token AAAA >/dev/null 2>"$E"; rc=$?
[ $rc -eq 1 ] && grep -q "403" "$E" && ok C12 || bad C12 "rc=$rc $(cat "$E")"
$T2EM delete "$URL" --token "$TOKEN" >/dev/null 2>&1

# ---------- C13-C18 arg errors ----------
printf 'x' | $T2EM push --secret boom >/dev/null 2>"$E"; rc=$?
[ $rc -eq 2 ] && grep -q -- "--secret is forbidden" "$E" && ok C13 || bad C13 "rc=$rc"
for t in 59 901 abc; do printf 'x' | $T2EM push --ttl "$t" >/dev/null 2>"$E"; rc=$?
  { [ $rc -eq 2 ] && grep -q "60..900" "$E"; } && ok "C14-ttl-$t" || bad "C14-ttl-$t" "rc=$rc"; done
$T2EM bogus >/dev/null 2>"$E"; rc=$?
[ $rc -eq 2 ] && grep -q "unknown command" "$E" && ok C15 || bad C15 "rc=$rc"
printf '' | $T2EM push --ttl 120 >"$O" 2>"$E"; rc=$?
[ $rc -eq 1 ] && [ ! -s "$O" ] && grep -q "empty" "$E" && ok C17 || bad C17 "rc=$rc err=$(cat "$E")"
$T2EM keygen >/dev/null 2>"$E"; rc=$?
[ $rc -eq 2 ] && grep -q -- "--out" "$E" && ok C18 || bad C18 "rc=$rc"
ALT="${ALT_BASE_URL:-https://t2em-relay.siteup24.workers.dev}"
WD=$(T2EM_BASE_URL="$ALT" $T2EM push --ttl 120 2>"$E" <<<"wd-cycle-$(rand)")
rc=$?
case "$WD" in https://*/*) ok "C16-push";; *) bad "C16-push" "rc=$rc url=$WD err=$(cat "$E")";; esac
WDOUT=$(T2EM_BASE_URL="$ALT" $T2EM pull "$WD" 2>"$E"); rc=$?
case "$WDOUT" in wd-cycle-*) ok "C16-pull";; *) bad "C16-pull" "rc=$rc";; esac
T2EM_BASE_URL="$ALT" $T2EM pull "$WD" >/dev/null 2>&1; [ $? -eq 1 ] && ok "C16-repeat-404" || bad "C16-repeat-404" "rc=$?"

# ---------- I5 spliced keyfile / I6 legacy / I13 wrong key ----------
printf '%s' "splice-$(rand)" | $T2EM push --to "$PUB" --ttl 120 >"$W/urla" 2>/dev/null
URL_A2=$(cat "$W/urla")
python3 - "$W/agent.key" "$W/spliced.key" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); d["fingerprint"]="0"*16
json.dump(d,open(sys.argv[2],"w"))
PY
chmod 600 "$W/spliced.key"
$T2EM pull "$URL_A2" --key "$W/spliced.key" >/dev/null 2>"$E"; rc=$?
[ $rc -eq 1 ] && grep -q "fingerprint mismatch" "$E" && ok I5 || bad I5 "rc=$rc $(cat "$E")"
python3 - "$W/agent.key" "$W/legacy.key" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
json.dump({"v":1,"kind":"t2em-x25519-key-v1","privateKey":d["privateKey"],"publicKey":d["publicKey"]},open(sys.argv[2],"w"))
PY
chmod 600 "$W/legacy.key"
printf '%s' "legacy-$(rand)" | $T2EM push --to "$PUB" --ttl 120 >"$W/urla3" 2>/dev/null
$T2EM pull "$(cat "$W/urla3")" --key "$W/legacy.key" >"$W/o" 2>"$E"; rc=$?
case "$(cat "$W/o")" in legacy-*) [ $rc -eq 0 ] && ok I6 || bad I6 "rc=$rc";; *) bad I6 "no secret: $(cat "$E")";; esac
printf '%s' "wrongkey-$(rand)" | $T2EM push --to "$PUB" --ttl 120 >"$W/urla4" 2>/dev/null
$T2EM pull "$(cat "$W/urla4")" --key "$W/keyB.key" >/dev/null 2>"$E"; rc=$?
[ $rc -eq 1 ] && grep -q "DECRYPTION_FAILED" "$E" && ok I13 || bad I13 "rc=$rc $(cat "$E")"

# ---------- H1/H5 ----------
ALL0600=$(stat -c %a "$W"/*.key | sort -u | tr -d '\n')
[ "$ALL0600" = "600" ] && ok H1 || bad H1 "$ALL0600"
UNIQ="leakprobe-$(rand)"
printf '%s' "$UNIQ" | $T2EM push --ttl 60 >/dev/null 2>&1
grep -r "$UNIQ" "$REPO" --exclude-dir=node_modules --exclude-dir=.git --exclude-dir=dist >/dev/null 2>&1 && bad H5 "leak" || ok H5

echo "=== PASS=$PASS FAIL=$FAIL ==="
[ -n "$FAILED_IDS" ] && echo "failed:$FAILED_IDS"

#!/usr/bin/env python3
"""examples/python-sdk.py — Python SDK (@t2em) end-to-end.

Покрывает: Mode B push/pull/delete, Mode A push/pull, обработку ошибок
по кодам (DECRYPTION_FAILED / MALFORMED), burn-after-read.

Требования: Python >= 3.10, `pip install t2em`.

Запуск:
    python examples/python-sdk.py
    T2EM_VERBOSE=1 python examples/python-sdk.py
"""
import os
import sys

from t2em import T2emClient, generate_x25519_keypair
from t2em.errors import T2emError  # код в e.code, не в тексте

BASE = os.environ.get("T2EM_BASE_URL", "https://t2em.com")
VERBOSE = os.environ.get("T2EM_VERBOSE") == "1"

PASS = FAIL = 0


def ok(msg):
    global PASS
    PASS += 1
    print(f"  ok   {msg}")


def bad(msg, detail=""):
    global FAIL
    FAIL += 1
    print(f"  FAIL {msg}" + (f" — {detail}" if detail else ""))


def note(msg):
    print(f"  --   {msg}")


def main():
    client = T2emClient(BASE)
    secret = "test-secret-py"

    print("== Mode B: push -> pull -> burn -> delete ==")

    # push
    try:
        drop = client.push(secret=secret, ttl=120)
        ok("push (Mode B)")
    except T2emError as e:
        bad("push (Mode B)", f"{e.code}: {e}")
        return 1

    if VERBOSE:
        note(f"url={drop.url}")
        note(f"delete_token={drop.delete_token}")
    else:
        ok("url shape") if "/s/" in drop.url and "#" in drop.url else bad("url shape", drop.url)

    # pull (единственное чтение)
    try:
        got = client.pull_text(drop.url)
        if got == secret:
            ok("pull_text returned the secret")
        else:
            bad("pull_text", f"len={len(got)}")
    except T2emError as e:
        bad("pull_text", f"{e.code}: {e}")

    # burn-after-read: повторный pull -> ошибка
    try:
        client.pull_text(drop.url)
        bad("burn-after-read", "second pull unexpectedly succeeded")
    except T2emError as e:
        if e.code in ("DECRYPTION_FAILED", "MALFORMED", "INVALID_LENGTH") or "not found" in str(e).lower():
            ok(f"burn-after-read -> {e.code}")
        else:
            note(f"burn-after-read -> {e.code}: {e}")

    # delete нового drop'а
    try:
        drop2 = client.push(secret=secret, ttl=120)
        client.delete(drop2.id, drop2.delete_token)
        ok("delete")
    except T2emError as e:
        bad("delete", f"{e.code}: {e}")

    print("\n== Mode A: keygen -> push -> pull -> wrong key ==")

    keys = generate_x25519_keypair()
    try:
        drop_a = client.push(secret=secret, ttl=120, recipient_pubkey=keys.public_key)
        ok("push (Mode A)")
    except T2emError as e:
        bad("push (Mode A)", f"{e.code}: {e}")
        return 1

    if "#" in drop_a.url:
        bad("Mode A url must not carry #key", drop_a.url.split("#")[0])
    else:
        ok("Mode A url has no #key")

    try:
        got = client.pull_text(drop_a.url, recipient_privkey=keys.private_key)
        ok("pull_text (Mode A)") if got == secret else bad("pull_text (Mode A)", f"len={len(got)}")
    except T2emError as e:
        bad("pull_text (Mode A)", f"{e.code}: {e}")

    # чужой ключ
    other = generate_x25519_keypair()
    try:
        drop_a2 = client.push(secret=secret, ttl=120, recipient_pubkey=keys.public_key)
        client.pull_text(drop_a2.url, recipient_privkey=other.private_key)
        bad("pull with wrong key", "unexpected success")
    except T2emError as e:
        ok(f"pull with wrong key -> {e.code}")

    print(f"\n== result: PASS={PASS} FAIL={FAIL} ==")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
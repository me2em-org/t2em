# Sender — бэклог (задел на потом)

Утверждено 2026-12-23. Обсуждение и решения — в чате; этот файл — только список отложенных возможностей.
Основа: пакет `@me2em/crypto` (версию пиновать), функции уже реализованы — при включении в v2 wire-формат v1 менять не требуется.

## 1. X3DH + конверты для офлайн-получателей
- Функции: `wrapKeyForRecipient`, `unwrapKeyForMe` (envelopes/key-wrapping), `initiateX3DH`, `completeX3DH`, `generateSignedPreKey`, `generateOneTimePreKeys`, `generatePreKeyBatch`, `publishableBundle` (x3dh/*).
- Сценарий: получатель не в сети в момент отправки (сейчас история расшифровывается только через перезаворачивание DEK присутствующими). Требует публикации prekey-бандлов на релее; OTK расходуется разрушающе.
- Дополнительно: база для 1:1-pairing устройств в стиле Me2eM.

## 2. Чанковое шифрование больших файлов (дропы)
- Функции: `generateFileKey`, `deriveChunkNonce`, `encryptMediaChunk`, `decryptMediaChunk` (envelopes/media-chunks).
- Сценарий: стриминговая загрузка/выдача больших файлов в `/s/<id>` по чанкам вместо одного конверта. Требование: уникальный fileKey на файл (иначе reuse keystream AES-GCM).

## 3. Channels (долгоживущие E2EE-каналы)
- Функции: `establishChannel`, `encryptChannelMessage`, `decryptChannelMessage`, `rotateChannel`, `destroyChannel`.
- Дает: ключи на сообщение из HKDF, replay-окно (1000 seq), ротация epoch (forward secrecy).
- Сценарий: парные каналы устройство↔устройство вне комнат (например, «мои устройства»), если потребуется.

## 4. Argon2id — парольные комнаты
- Функции: `deriveKeyArgon2id`, `generateArgon2salt`→`generateArgon2Salt`, `verifyArgon2`, `ARGON2_PROFILES`.
- Сценарий: вход в комнату по паролю вместо/вдобавок к 6-символьному коду; также шифрование seed на диске (PIN/биометрия).

## 5. MCP-тулзы Sender
- Расширение `@t2em/mcp-server`: `t2em_sender_create` / `t2em_sender_send` / `t2em_sender_read` (+ list/leave).
- Агент = участник комнаты со своим seed (env/config), WS-клиент на Node, та же крипто-схема.
- Следить за гайдом for-agents: не сжигать дропы GET-ом по HTML.

## 6. SAS-верификация (усиление)
- v1: отпечаток комнаты показывается, сверка добровольная.
- Задел: явный экран сверки при первом join пары устройств, история отпечатков устройств в IndexedDB (обнаружение подмены ключа при повторных встречах).

## Не входит и не планируется
- Пересмотр транспортного решения (WS + hibernation утверждено).
- Попарное шифрование payload N-1 раз (утверждена схема DEK + wraps).

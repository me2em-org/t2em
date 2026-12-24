/**
 * Shared Hono application of the Blind Relay (ТЗ §3.4):
 * both the Cloudflare Workers entry (`worker.ts`) and the self-hosted
 * Node entry (`node.ts`) mount exactly this app; only the storage
 * adapter differs.
 *
 * Этап 1B — full drop API per ТЗ §5:
 *   POST   /api/v1/drop       — create a drop (§5.2)
 *   GET    /s/:id             — read a drop, GETDEL by default (§5.3)
 *   DELETE /api/v1/drop/:id   — early destruction via delete token (§5.4)
 *   GET    /health            — health check incl. storage ping (§5.6)
 * plus the Этап 0 liveness probe `/healthz`.
 *
 * Zero-Knowledge duties implemented here (ТЗ §6.3, §5.1):
 *   - request bodies are never logged and never echoed;
 *   - client IPs are hashed (sha256) into the rate-limit key and never
 *     stored or logged in plaintext;
 *   - errors follow the §4.5 taxonomy (`code` field, integration by
 *     code — never by message text).
 */
import { Hono, type Context } from 'hono';
import { randomBytes } from '@me2em/crypto';
import {
  MAX_TTL_SECONDS,
  MIN_TTL_SECONDS,
  T2EM_PROTOCOL_VERSION,
  type Envelope,
  type EnvelopeValidationError,
  b64uEncode,
  encodeUtf8,
  generateRoomCode,
  normalizeRoomCode,
  safeJsonParse,
  sha256Hex,
  validateEnvelope,
} from '@t2em/protocol';
import type { RelayStorage } from './storage/types.js';
import { T2EM_RELAY_VERSION } from './version.js';
import {
  UI_ASSETS,
  WEB_UI_CSP,
  renderAgentsPage,
  renderHelpPage,
  renderHomePage,
  renderNotFoundPage,
  renderOpenPage,
  renderSenderEntryPage,
  renderSenderRoomPage,
} from '@t2em/web-ui';

export interface AppDeps {
  storage: RelayStorage;
  /** Origin used to build drop URLs (§5.1: https://t2em.com). */
  publicOrigin?: string;
  /** §5.1: POST /drop limit per IP — minute window (default 30/min; ТЗ says 10/min, raised per confirmed review note so §7.3 provisioning at scale stays feasible). */
  rateLimitDropPerMinute?: number;
  /** §5.1: POST /drop limit per IP — hour window (default 100/hour). */
  rateLimitDropPerHour?: number;
  /** §5.1: GET /s/:id limit per IP — minute window (default 60/min). */
  rateLimitFetchPerMinute?: number;
  /** §5.1: DELETE /drop/:id limit per IP — minute window (default 60/min). */
  rateLimitDeletePerMinute?: number;
  /** §5.1 JSON-bomb guard: max fields in the envelope object (default 10). */
  maxEnvelopeFields?: number;
  /**
   * §5.1 global active-drops budget. The guard refuses POST /drop with
   * 503 once DBSIZE reaches 2× this number of keys (every drop owns
   * `drop:{id}` + `delete:{id}`; ratelimit counters and burn markers
   * make the effective drop ceiling slightly conservative). Deliberate
   * deviation from the §6.1 INCR/DECR counter: Redis never decrements
   * an expired key, so a counter leaks upward and would eventually 503
   * a healthy service. DBSIZE is O(1) and self-correcting (§9.5).
   */
  globalActiveDropsLimit?: number;
  /** §5.1 max request payload in bytes (default 64 KiB). */
  maxPayloadBytes?: number;
  /** Epoch-ms clock — injectable for tests. */
  now?: () => number;
  /** Drop-id generator (uuid v4). */
  genId?: () => string;
  /** Delete-token generator (base64url of 32 random bytes, §5.2). */
  genDeleteToken?: () => Promise<string>;
  /**
   * Client-IP resolver. The returned value is hashed immediately and
   * never stored or logged in plaintext (§6.3).
   */
  getClientIp?: (c: Context) => string;
  /**
   * Sender room backend (Sender ТЗ §5) — WS upgrade routing and room
   * allocation live in a Durable Object on Workers. `undefined` (e.g.
   * the self-hosted Node entry) degrades every /sender route to 501
   * NOT_IMPLEMENTED instead of half-working.
   */
  sender?: SenderBackend;
  /** Sender: POST /sender/api/create limit per IP — minute window (default 10/min). */
  rateLimitSenderPerMinute?: number;
}

/**
 * Sender room backend (Sender ТЗ §5): the worker implements it with a
 * Durable Object namespace; tests use in-memory fakes.
 */
export interface SenderBackend {
  /** Allocate the room code; returns false when the code already exists. */
  createRoom(code: string): Promise<boolean>;
}

const DEFAULT_PUBLIC_ORIGIN = 'https://t2em.com';
const DEFAULT_RATE_LIMIT_DROP_PER_MINUTE = 30;
const DEFAULT_RATE_LIMIT_DROP_PER_HOUR = 100;
const DEFAULT_RATE_LIMIT_FETCH_PER_MINUTE = 60;
const DEFAULT_RATE_LIMIT_DELETE_PER_MINUTE = 60;
const DEFAULT_RATE_LIMIT_SENDER_PER_MINUTE = 10;
const DEFAULT_MAX_ENVELOPE_FIELDS = 10;
const DEFAULT_GLOBAL_ACTIVE_DROPS_LIMIT = 1_000_000;
const DEFAULT_MAX_PAYLOAD_BYTES = 65536; // 64 KB (§5.1)

/** Only v4 uuids are issued by this relay; strict format = anti-enum. */
const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

/** Headers applied to every response (ТЗ §3.1, §5.1, §8.6). */
function applySecurityHeaders(c: Context): void {
  c.header('X-Content-Type-Options', 'nosniff');
  c.header('X-Frame-Options', 'DENY');
  c.header('Referrer-Policy', 'no-referrer');
  // Zero-Knowledge transport hygiene: nothing dynamic is cacheable.
  c.header('Cache-Control', 'no-store, no-cache, private');
}

/**
 * Reverse a hex string comparison in constant time (§5.4): the delete
 * token hash must not leak prefix-match information to a brute force.
 */
function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/** Default IP resolver — Workers `CF-Connecting-IP` first, proxies after. */
function defaultClientIp(c: Context): string {
  return (
    c.req.header('CF-Connecting-IP') ??
    c.req.header('X-Real-IP') ??
    c.req.header('X-Forwarded-For')?.split(',')[0]?.trim() ??
    'unknown'
  );
}

export function createApp(deps: AppDeps): Hono {
  const {
    storage,
    publicOrigin = DEFAULT_PUBLIC_ORIGIN,
    rateLimitDropPerMinute = DEFAULT_RATE_LIMIT_DROP_PER_MINUTE,
    rateLimitDropPerHour = DEFAULT_RATE_LIMIT_DROP_PER_HOUR,
    rateLimitFetchPerMinute = DEFAULT_RATE_LIMIT_FETCH_PER_MINUTE,
    rateLimitDeletePerMinute = DEFAULT_RATE_LIMIT_DELETE_PER_MINUTE,
    rateLimitSenderPerMinute = DEFAULT_RATE_LIMIT_SENDER_PER_MINUTE,
    maxEnvelopeFields = DEFAULT_MAX_ENVELOPE_FIELDS,
    globalActiveDropsLimit = DEFAULT_GLOBAL_ACTIVE_DROPS_LIMIT,
    maxPayloadBytes = DEFAULT_MAX_PAYLOAD_BYTES,
    now = Date.now,
    genId = () => crypto.randomUUID(),
    genDeleteToken = async () => b64uEncode(randomBytes(32)),
    getClientIp = defaultClientIp,
    sender,
  } = deps;

  const app = new Hono();

  app.use('*', async (c, next) => {
    applySecurityHeaders(c);
    await next();
  });

  /** Single error body builder — integration by `code`, never text. */
  type ApiErrorStatus = 400 | 401 | 403 | 404 | 413 | 429 | 500 | 503;
  const apiError = (
    c: Context,
    status: ApiErrorStatus,
    code: string,
    message: string,
  ) => c.json({ error: { code, message } }, status);

  /**
   * 404 for "does not exist / expired / already read" (§5.3) — one
   * shared builder so every anti-enumeration path returns an identical
   * body. Timing: valid-uuid reads always perform the same two storage
   * ops (marker + GETDEL/GET) whether the drop exists or not.
   */
  const notFound = (c: Context): Response => apiError(c, 404, 'NOT_FOUND', 'Not found');

  /** Which API endpoint family a request belongs to (§5.1 buckets). */
  type RateLimitEndpoint = 'drop' | 'fetch' | 'delete' | 'sender';

  const RATE_LIMIT_CONFIG: Record<
    RateLimitEndpoint,
    { minute: number; hour?: number; tag: string }
  > = {
    drop: { minute: rateLimitDropPerMinute, hour: rateLimitDropPerHour, tag: 'post' },
    fetch: { minute: rateLimitFetchPerMinute, tag: 'get' },
    delete: { minute: rateLimitDeletePerMinute, tag: 'del' },
    sender: { minute: rateLimitSenderPerMinute, tag: 'sender' },
  };

  /**
   * Per-endpoint, per-IP fixed-window rate limiting (§5.1, §6.1):
   * `ratelimit:{sha256(ip)}:{endpoint}:{m{minute}|h{hour}}`, INCR +
   * EX 60 / EX 3600. POST /drop additionally owns an hourly bucket.
   * The raw IP exists only inside this call frame.
   */
  const enforceRateLimit = async (
    c: Context,
    endpoint: RateLimitEndpoint,
  ): Promise<Response | null> => {
    const cfg = RATE_LIMIT_CONFIG[endpoint];
    const ip = getClientIp(c);
    const ipHash = await sha256Hex(encodeUtf8(ip));
    const nowSec = Math.floor(now() / 1000);
    const minute = Math.floor(nowSec / 60);

    const limited = async (windowKey: string, limit: number, windowSec: number): Promise<Response | null> => {
      const count = await storage.hitRateLimit(`${ipHash}:${windowKey}`, windowSec);
      if (count <= limit) return null;
      const retryAfter = Math.max(1, (Math.floor(nowSec / windowSec) + 1) * windowSec - nowSec);
      return c.json(
        { error: { code: 'RATE_LIMITED', message: 'Too many requests' } },
        429,
        {
          'X-RateLimit-Limit': String(limit),
          'X-RateLimit-Remaining': '0',
          'Retry-After': String(retryAfter),
        },
      );
    };

    const tripped = await limited(`${cfg.tag}:m${minute}`, cfg.minute, 60);
    if (tripped) return tripped;
    if (cfg.hour !== undefined) {
      const hour = Math.floor(nowSec / 3600);
      return limited(`${cfg.tag}:h${hour}`, cfg.hour, 3600);
    }
    return null;
  };

  // -- §5.6 health -----------------------------------------------------------

  app.get('/health', async (c) => {
    const alive = await storage.ping().catch(() => false);
    if (!alive) {
      return c.json({ status: 'degraded', redis: 'unavailable' }, 503);
    }
    return c.json({ status: 'ok', redis: 'ok', version: T2EM_RELAY_VERSION });
  });

  // -- §5.2 create ------------------------------------------------------------

  app.post('/api/v1/drop', async (c) => {
    const limited = await enforceRateLimit(c, 'drop');
    if (limited) return limited;

    const text = await c.req.text();
    // §5.1 max payload — checked before parsing (cheap reject first).
    if (text.length > maxPayloadBytes || encodeUtf8(text).length > maxPayloadBytes) {
      return apiError(c, 413, 'PAYLOAD_TOO_LARGE', 'Payload exceeds 64 KB');
    }

    let parsed: unknown;
    try {
      parsed = safeJsonParse(text);
    } catch (err) {
      if ((err as EnvelopeValidationError).name === 'EnvelopeValidationError') {
        // Forbidden prototype-pollution keys (§11.4) — MALFORMED.
        return apiError(c, 400, 'MALFORMED', 'Forbidden key in JSON body');
      }
      return apiError(c, 400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const body = parsed as Record<string, unknown>;

    // §5.1 JSON-bomb guard: the envelope may carry at most
    // `maxEnvelopeFields` keys. Checked on the RAW object before
    // validateEnvelope, which rebuilds a clean envelope and silently
    // drops unknown keys — the wall must stand on the incoming bytes.
    if (typeof body.envelope === 'object' && body.envelope !== null) {
      const fieldCount = Object.keys(body.envelope as object).length;
      if (fieldCount > maxEnvelopeFields) {
        return apiError(c, 400, 'MALFORMED', `Envelope exceeds ${maxEnvelopeFields} fields`);
      }
    }

    let envelope: Envelope;
    try {
      envelope = validateEnvelope(body.envelope);
    } catch (err) {
      if ((err as EnvelopeValidationError).name === 'EnvelopeValidationError') {
        const e = err as EnvelopeValidationError;
        return apiError(c, 400, e.code, e.message);
      }
      return apiError(c, 400, 'MALFORMED', 'Invalid envelope');
    }

    const ttl = body.ttl;
    if (typeof ttl !== 'number' || !Number.isInteger(ttl) || ttl < MIN_TTL_SECONDS || ttl > MAX_TTL_SECONDS) {
      return apiError(
        c,
        400,
        'INVALID_TTL',
        `ttl must be an integer between ${MIN_TTL_SECONDS} and ${MAX_TTL_SECONDS}`,
      );
    }

    const burn = body.burn_after_reading === undefined ? true : body.burn_after_reading;
    if (typeof burn !== 'boolean') {
      return apiError(c, 400, 'MALFORMED', 'burn_after_reading must be a boolean');
    }

    // §5.1 global active-drops budget (§9.5: POST → 503, GET/DELETE
    // unaffected). Checked after validation, before the writes: a
    // malformed request must say "400", not "we're full".
    const size = await storage.dbsize();
    if (size !== null && size >= globalActiveDropsLimit * 2) {
      return apiError(c, 503, 'GLOBAL_LIMIT_EXCEEDED', 'Global active drops limit reached');
    }

    const id = genId();
    const deleteToken = await genDeleteToken();
    const tokenHash = await sha256Hex(encodeUtf8(deleteToken));

    // Three independent writes; no MULTI in the REST interface. A
    // partial failure leaves orphan keys that expire within the TTL —
    // never a confidentiality issue (§6.4).
    await storage.putDrop(id, JSON.stringify(envelope), ttl);
    await storage.putDeleteTokenHash(id, tokenHash, ttl);
    if (!burn) await storage.putBurnMarker(id, ttl);

    return c.json(
      {
        id,
        url: `${publicOrigin}/s/${id}`,
        expires_in: ttl,
        delete_token: deleteToken,
      },
      201,
    );
  });

  // -- §5.3 read ---------------------------------------------------------------

  /**
   * Content negotiation (§5.3): browsers (`Accept: text/html`) get the
   * decrypting Web UI with the envelope embedded as JSON data — the
   * drop is consumed by THIS very request, so no second fetch is ever
   * made (read-exactly-once, §6.4). Every other client gets the JSON
   * contract. The 404 body is identical for missing/expired/already-read
   * within each modality (§5.3 anti-enumeration).
   */
  app.get('/s/:id', async (c) => {
    const limited = await enforceRateLimit(c, 'fetch');
    if (limited) return limited;

    const wantsHtml = (c.req.header('Accept') ?? '').includes('text/html');
    const id = c.req.param('id');
    // uuid format is public knowledge — rejecting it early leaks only
    // what the sender already knows; existing-vs-missing stays uniform.
    if (id.length > 64 || !UUID_V4_RE.test(id)) {
      return wantsHtml ? c.html(renderNotFoundPage(), 404) : notFound(c);
    }

    // §6.1 refinement: burn:{id} marker exists only for non-burn drops,
    // so both branches below run exactly two storage ops and the 404
    // body is byte-identical for missing/expired/already-read (§5.3).
    const nonBurn = await storage.getBurnMarker(id);
    const value = nonBurn ? await storage.getDrop(id) : await storage.consumeDrop(id);
    if (value === null) {
      return wantsHtml ? c.html(renderNotFoundPage(), 404) : notFound(c);
    }

    const envelope = JSON.parse(value) as Envelope;
    if (wantsHtml) return c.html(renderOpenPage(envelope));
    return c.json({ envelope });
  });

  // -- §5.4 destroy -------------------------------------------------------------

  app.delete('/api/v1/drop/:id', async (c) => {
    const limited = await enforceRateLimit(c, 'delete');
    if (limited) return limited;

    const token = c.req.header('X-Delete-Token');
    if (typeof token !== 'string' || token.length === 0) {
      return apiError(c, 401, 'UNAUTHORIZED', 'X-Delete-Token header is required');
    }

    const id = c.req.param('id');
    if (id.length > 64 || !UUID_V4_RE.test(id)) return notFound(c);

    const storedHash = await storage.getDeleteTokenHash(id);
    if (storedHash === null) return notFound(c);

    const providedHash = await sha256Hex(encodeUtf8(token));
    if (!timingSafeEqualHex(providedHash, storedHash)) {
      return apiError(c, 403, 'FORBIDDEN', 'Invalid delete token');
    }

    await storage.destroyDrop(id);
    // Idempotent by design: deleting an already-read (burned) drop
    // still clears delete:{id} and reports success (§5.4).
    return c.json({ deleted: true });
  });

  // -- Sender rooms (Sender ТЗ, M1) --------------------------------------------
  //
  // The room pages and the create API live here; the WebSocket upgrade
  // (`/sender/ws`) is routed to the Durable Object by the worker entry
  // BEFORE this app (a Hono handler cannot own a Workers 101 response).
  // Without a backend (self-hosted Node) every sender route degrades
  // to 501 NOT_IMPLEMENTED — no half-working surface.

  const requireSender = (): SenderBackend => {
    if (!sender) throw new Error('NOT_IMPLEMENTED: sender backend is not wired in this deployment');
    return sender;
  };

  /**
   * POST /sender/api/create — allocate a room code. Codes are random
   * (6-char Crockford base32); on the (1 − 1/2³⁰)ⁿ collision the
   * create op returns false and the loop retries (Sender ТЗ §3).
   */
  app.post('/sender/api/create', async (c) => {
    const backend = requireSender();
    const limited = await enforceRateLimit(c, 'sender');
    if (limited) return limited;

    for (let attempt = 0; attempt < 5; attempt++) {
      const code = generateRoomCode();
      if (await backend.createRoom(code)) {
        return c.json({ code, url: `${publicOrigin}/sender/${code}` }, 201);
      }
    }
    return apiError(c, 503, 'GLOBAL_LIMIT_EXCEEDED', 'Could not allocate a room code');
  });

  /** GET /sender — entry screen: create a room or join by code. */
  app.get('/sender', (c) => {
    requireSender();
    c.header('Content-Security-Policy', WEB_UI_CSP);
    return c.html(renderSenderEntryPage());
  });

  /**
   * GET /sender/:code — room screen. A malformed code renders the
   * entry page (rooms are join-or-create, no other 404 surface).
   */
  app.get('/sender/:code', (c) => {
    requireSender();
    const code = normalizeRoomCode(c.req.param('code') ?? '');
    c.header('Content-Security-Policy', WEB_UI_CSP);
    return c.html(code ? renderSenderRoomPage(code) : renderSenderEntryPage());
  });

  // -- Этап 1D embedded Web UI (§3.2, §5.3, §7.1) -------------------------------

  /** Landing + create page; the browser does all Mode B crypto. */
  app.get('/', (c) => {
    c.header('Content-Security-Policy', WEB_UI_CSP);
    return c.html(renderHomePage());
  });

  /** Static guide for LLM agents — no drop interaction, repeat-safe. */
  app.get('/for-agents', (c) => {
    c.header('Content-Security-Policy', WEB_UI_CSP);
    return c.html(renderAgentsPage());
  });

  /** Human-friendly documentation page — use cases, FAQ, security model. */
  app.get('/help', (c) => {
    c.header('Content-Security-Policy', WEB_UI_CSP);
    return c.html(renderHelpPage());
  });

  /** Static same-origin assets (CSP: script-src/style-src 'self'). */
  for (const asset of UI_ASSETS) {
    app.get(asset.path, (c) => {
      c.header('Content-Security-Policy', WEB_UI_CSP);
      return c.body(asset.body, 200, { 'Content-Type': asset.contentType });
    });
  }

  // -- Этап 0 liveness probe (infra monitors) ----------------------------------

  app.get('/healthz', (c) =>
    c.json({
      ok: true,
      service: 't2em-relay',
      version: T2EM_RELAY_VERSION,
      protocol: T2EM_PROTOCOL_VERSION,
    }),
  );

  // §5.3 anti-enumeration: the fallback 404 must be byte-identical to the
  // drop-not-found 404 — message text must not leak which paths are routes.
  app.notFound((c) => notFound(c));

  // Zero-logging: report the failure class, never request bodies.
  app.onError((err, c) => {
    if (err instanceof Error && err.message.startsWith('NOT_IMPLEMENTED')) {
      return c.json({ error: { code: 'NOT_IMPLEMENTED', message: err.message } }, 501);
    }
    return c.json({ error: { code: 'INTERNAL', message: 'Internal error' } }, 500);
  });

  return app;
}

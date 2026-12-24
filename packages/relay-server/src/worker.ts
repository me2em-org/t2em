/**
 * Cloudflare Workers entry (ТЗ §3.4, deployment mode 1).
 * Same Hono app as the Node entry — only the storage adapter differs.
 *
 * Secrets (set once via `wrangler secret put`):
 *   UPSTASH_REDIS_REST_URL, UPSTASH_REDIS_REST_TOKEN
 *
 * Optional vars (wrangler.jsonc `[vars]`, unset = app defaults):
 *   T2EM_PUBLIC_ORIGIN — share-link origin override (§5.2 `url`)
 *   RATE_LIMIT_DROP_PER_MINUTE   — POST /drop, minute bucket (default 30)
 *   RATE_LIMIT_DROP_PER_HOUR     — POST /drop, hour bucket (default 100)
 *   RATE_LIMIT_FETCH_PER_MINUTE  — GET /s/:id (default 60)
 *   RATE_LIMIT_DELETE_PER_MINUTE — DELETE /drop/:id (default 60)
 *   RATE_LIMIT_SENDER_PER_MINUTE — POST /sender/api/create (default 10)
 *   MAX_ENVELOPE_FIELDS          — JSON-bomb guard (default 10)
 *   GLOBAL_ACTIVE_DROPS_LIMIT    — §5.1 budget in drops (default 1 000 000)
 *
 * Sender rooms (Sender ТЗ §5) live in the SENDER_ROOM Durable Object
 * namespace (SQLite class, see infra/wrangler.jsonc migrations). The
 * WS upgrade is routed to the DO before the Hono app — a 101 upgrade
 * response must come straight from the DO stub.
 */
import { createApp, type AppDeps, type SenderBackend } from './app.js';
import { UpstashRelayStorage } from './storage/upstash.js';
import { InMemoryRelayStorage } from './storage/memory.js';
import { SenderRoomDO } from './sender/do.js';
import { SenderRegistryDO } from './sender/registry-do.js';
import { isRoomCode, normalizeRoomCode } from '@t2em/protocol';

export { SenderRoomDO, SenderRegistryDO };

export interface Env {
  /** Upstash REST endpoint (https://...upstash.io). */
  readonly UPSTASH_REDIS_REST_URL: string;
  /** Upstash REST token — injected as a Worker secret, never hardcoded. */
  readonly UPSTASH_REDIS_REST_TOKEN: string;
  /** Optional share-link origin override (see file comment). */
  readonly T2EM_PUBLIC_ORIGIN?: string;
  /** §5.1 tuning — see file comment; unset = built-in defaults. */
  readonly RATE_LIMIT_DROP_PER_MINUTE?: string;
  readonly RATE_LIMIT_DROP_PER_HOUR?: string;
  readonly RATE_LIMIT_FETCH_PER_MINUTE?: string;
  readonly RATE_LIMIT_DELETE_PER_MINUTE?: string;
  readonly RATE_LIMIT_SENDER_PER_MINUTE?: string;
  readonly MAX_ENVELOPE_FIELDS?: string;
  readonly GLOBAL_ACTIVE_DROPS_LIMIT?: string;
  /** Sender rooms — SQLite-backed DO (infra/wrangler.jsonc). */
  readonly SENDER_ROOM?: DurableObjectNamespace;
  /** Durable room registry (stage-2 revival) — same infra file. */
  readonly SENDER_REGISTRY?: DurableObjectNamespace;
}

/** Env vars are strings — parse defensively, ignore junk, keep defaults. */
function numVar(value: string | undefined): number | undefined {
  if (value === undefined || value === '') return undefined;
  const n = Number(value);
  return Number.isFinite(n) ? n : undefined;
}

export default {
  async fetch(request, env, _ctx) {
    // -- Sender WebSocket upgrade → Durable Object (Sender ТЗ §5) --
    const url = new URL(request.url);
    if (url.pathname === '/sender/ws') {
      if (!env.SENDER_ROOM) {
        return Response.json({ error: { code: 'NOT_IMPLEMENTED', message: 'sender backend not wired' } }, { status: 501 });
      }
      const code = normalizeRoomCode(url.searchParams.get('room') ?? '');
      if (!code || !isRoomCode(code)) {
        return Response.json({ error: { code: 'MALFORMED', message: 'invalid room code' } }, { status: 400 });
      }
      return env.SENDER_ROOM.get(env.SENDER_ROOM.idFromName(code)).fetch(request);
    }

    const limits: Partial<AppDeps> = {
      ...(numVar(env.RATE_LIMIT_DROP_PER_MINUTE) !== undefined
        ? { rateLimitDropPerMinute: numVar(env.RATE_LIMIT_DROP_PER_MINUTE) }
        : {}),
      ...(numVar(env.RATE_LIMIT_DROP_PER_HOUR) !== undefined
        ? { rateLimitDropPerHour: numVar(env.RATE_LIMIT_DROP_PER_HOUR) }
        : {}),
      ...(numVar(env.RATE_LIMIT_FETCH_PER_MINUTE) !== undefined
        ? { rateLimitFetchPerMinute: numVar(env.RATE_LIMIT_FETCH_PER_MINUTE) }
        : {}),
      ...(numVar(env.RATE_LIMIT_DELETE_PER_MINUTE) !== undefined
        ? { rateLimitDeletePerMinute: numVar(env.RATE_LIMIT_DELETE_PER_MINUTE) }
        : {}),
      ...(numVar(env.RATE_LIMIT_SENDER_PER_MINUTE) !== undefined
        ? { rateLimitSenderPerMinute: numVar(env.RATE_LIMIT_SENDER_PER_MINUTE) }
        : {}),
      ...(numVar(env.MAX_ENVELOPE_FIELDS) !== undefined
        ? { maxEnvelopeFields: numVar(env.MAX_ENVELOPE_FIELDS) }
        : {}),
      ...(numVar(env.GLOBAL_ACTIVE_DROPS_LIMIT) !== undefined
        ? { globalActiveDropsLimit: numVar(env.GLOBAL_ACTIVE_DROPS_LIMIT) }
        : {}),
    };

    const sender: SenderBackend | undefined = env.SENDER_ROOM
      ? {
          async createRoom(code: string): Promise<boolean> {
            const stub = env.SENDER_ROOM!.get(env.SENDER_ROOM!.idFromName(code));
            const res = await stub.fetch(new Request(`https://sender-room.internal/create?room=${code}`, { method: 'POST' }));
            if (!res.ok) return false;
            return true;
          },
        }
      : undefined;

    // Storage adapter: Upstash when the secrets are configured (the
    // production contract, ТЗ §3.4). `wrangler dev` / CI without the
    // Upstash secrets falls back to the in-memory adapter — sender
    // rooms and rate limiting keep working (per-isolate counters),
    // while every deployment MUST have both secrets set: the app
    // refuses to boot a half-configured production storage.
    const hasUpstash = Boolean(env.UPSTASH_REDIS_REST_URL && env.UPSTASH_REDIS_REST_TOKEN);
    const app = createApp({
      storage: hasUpstash
        ? new UpstashRelayStorage({
            url: env.UPSTASH_REDIS_REST_URL!,
            token: env.UPSTASH_REDIS_REST_TOKEN!,
          })
        : new InMemoryRelayStorage(),
      ...(env.T2EM_PUBLIC_ORIGIN ? { publicOrigin: env.T2EM_PUBLIC_ORIGIN } : {}),
      ...limits,
      ...(sender ? { sender } : {}),
    });
    return app.fetch(request);
  },
} satisfies ExportedHandler<Env>;

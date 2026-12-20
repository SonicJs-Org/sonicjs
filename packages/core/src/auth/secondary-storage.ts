/**
 * SonicJS's `SecondaryStorage` for Better Auth, backed by Cloudflare KV (`CACHE_KV`).
 *
 * WHY OURS RATHER THAN `better-auth-cloudflare`'s `createKVStorage`:
 *
 * Better Auth 1.7 made `getAndDelete` and `increment` REQUIRED members of the interface (both
 * were optional in 1.6). The shim's storage (0.4.x) implements only `get`, `set` and `delete`,
 * and is typed that way. It would work here, because two settings in `auth/config.ts`
 * (described below) keep Better Auth off both members. This object is used instead so that
 * those two settings cannot quietly regress:
 *   - it is typed as Better Auth's full `SecondaryStorage`, so the day Better Auth adds another
 *     required member, `tsc --noEmit` fails on this file;
 *   - if either setting is ever removed, `getAndDelete` logs a warning and `increment` throws an
 *     error naming the setting, instead of Better Auth's bare "is not a function".
 *
 * WHAT KV CAN AND CANNOT DO. KV offers no compare-and-swap, no conditional writes and no
 * atomic counters; concurrent writes to one key are last-write-wins, a key accepts at most one
 * write per second, and reads are eventually consistent across locations. Better Auth documents
 * both new members as atomic. KV cannot honour that, so neither can this file. The two
 * operations that need atomicity are therefore routed elsewhere in `auth/config.ts`:
 * verification values to D1 (`verification.storeInDatabase: true`) and rate-limit counters to
 * `rateLimit.storage`. Sessions live here, and Better Auth still writes each verification value
 * here too and reads it here first — but the single-use CONSUME (find + delete) runs against D1,
 * which is what makes a code or link redeemable once.
 */
import type { BetterAuthOptions } from 'better-auth'
import type { KVNamespace } from '@cloudflare/workers-types'

/** Better Auth's own interface, derived from the options type (no deep import of `@better-auth/core`). */
type SecondaryStorage = NonNullable<BetterAuthOptions['secondaryStorage']>

/** KV rejects an `expirationTtl` below 60 seconds. */
const KV_MIN_TTL_SECONDS = 60

// Better Auth signs out each other session with its own list write, all at once: enough
// retries for about eight of them to take turns.
const KV_WRITE_RETRIES = 8

type SessionRef = { token: string; expiresAt: number }

const isSessionRef = (s: unknown): s is SessionRef =>
  typeof (s as SessionRef | null)?.token === 'string' && typeof (s as SessionRef | null)?.expiresAt === 'number'

function parseSessionList(raw: string | null | undefined): SessionRef[] {
  try {
    const list: unknown = raw ? JSON.parse(raw) : []
    return Array.isArray(list) ? list.filter(isSessionRef) : []
  } catch {
    return []
  }
}

/**
 * The session list this request meant to write, re-applied on top of `latest`: drop what it
 * removed, add or update what it changed, keep what another request added meanwhile.
 * `seen` is every copy of the list this request read. A session counts as removed only if every
 * copy had it, so one read cannot mistake a session that arrived after another read for a removal,
 * or if this request added it itself and a later read showed it there (two-factor sign-in adds a
 * session, then deletes it).
 */
function mergeSessionLists(
  seen: (string | null)[],
  added: Set<string>,
  ours: string | null,
  latest: string | null,
): SessionRef[] {
  const copies = seen.map(parseSessionList)
  const inEvery = (token: string) => copies.every((copy) => copy.some((s) => s.token === token))
  const inAny = (token: string, expiresAt?: number) =>
    copies.some((copy) => copy.some((s) => s.token === token && (expiresAt === undefined || s.expiresAt === expiresAt)))
  const current = parseSessionList(latest)
  const present = new Set(current.map((s) => s.token))
  const want = parseSessionList(ours)
  const wanted = new Set(want.map((s) => s.token))
  // A session this request refreshed but another request removed meanwhile stays removed.
  const changed = want.filter((s) => !inAny(s.token, s.expiresAt) && (!inAny(s.token) || present.has(s.token)))
  const removed = [...copies.flat().map((s) => s.token), ...added].filter(
    (t) => !wanted.has(t) && (inEvery(t) || (added.has(t) && inAny(t))),
  )
  const replaced = new Set([...removed, ...changed.map((s) => s.token)])
  const now = Date.now()
  return [...current.filter((s) => !replaced.has(s.token)), ...changed]
    .filter((s) => s.expiresAt > now)
    .sort((a, b) => a.expiresAt - b.expiresAt)
}

/**
 * Build the secondary storage Better Auth uses for session caching — or `undefined` when there
 * is no KV binding, in which case Better Auth keeps sessions in D1 only.
 */
export function createSecondaryStorage(kv: KVNamespace | undefined): SecondaryStorage | undefined {
  if (!kv) return undefined

  // Per-instance: `createAuth` builds one per request, so this warns once per request that
  // reaches the path, and keeps mutable state out of the module (an isolate would otherwise
  // carry it between unrelated requests).
  let warnedNonAtomicConsume = false
  // What this request read per key, and the sessions it added: a retried write is re-applied to the latest value.
  const reads = new Map<string, (string | null)[]>()
  const added = new Map<string, Set<string>>()

  // Clamp rather than fail: KV rejects a sub-60s TTL outright. A value that outlives its
  // window is still rejected on read, because Better Auth checks the `expiresAt` it stores
  // inside the payload.
  const put = (key: string, value: string | null, ttl?: number) =>
    value === null
      ? kv.delete(key)
      : kv.put(key, value, ttl === undefined ? undefined : { expirationTtl: Math.max(ttl, KV_MIN_TTL_SECONDS) })

  /**
   * Write, waiting out KV's one-write-per-second-per-key limit. Every sign-in and sign-out
   * rewrites the user's session list under one key, so two close together get a 429, which
   * would otherwise fail the sign-in. A 429 means another request just wrote this key, so the
   * retry applies this request's change to what that request wrote instead of overwriting it.
   * KV reads can lag a write made elsewhere, so this narrows the race; it cannot close it.
   *
   * Only the list is retried: it is the key written often enough to hit the limit. Retrying a
   * session record or revocation time means reading it back, and a stale read could undo a sign-out.
   */
  const write = async (key: string, ours: string | null, ourTtl?: number): Promise<void> => {
    const seen = reads.get(key)
    // Only sessions this request brought in, never ones a merge picked up from another request.
    const fresh = parseSessionList(ours).filter(
      (s) => !(seen ?? []).some((copy) => parseSessionList(copy).some((c) => c.token === s.token)),
    )
    let value = ours
    let ttl = ourTtl
    for (let attempt = 0; ; attempt++) {
      try {
        await put(key, value, ttl)
        if (key.startsWith('active-sessions-') && fresh.length) {
          added.set(key, new Set([...(added.get(key) ?? []), ...fresh.map((s) => s.token)]))
        }
        return
      } catch (error) {
        if (!key.startsWith('active-sessions-') || attempt >= KV_WRITE_RETRIES || !/\b429\b/.test(String(error))) throw error
        // The jitter makes concurrent writers less likely to collide again.
        await new Promise((resolve) => setTimeout(resolve, 1000 + Math.random() * 500))
        if (seen === undefined) continue
        const merged = mergeSessionLists(seen, added.get(key) ?? new Set(), ours, await kv.get(key))
        value = merged.length ? JSON.stringify(merged) : null
        ttl = merged.length ? Math.ceil((merged.at(-1)!.expiresAt - Date.now()) / 1000) : undefined
      }
    }
  }

  return {
    get: async (key) => {
      const value = await kv.get(key)
      reads.set(key, [...(reads.get(key) ?? []), value])
      return value
    },

    set: async (key, value, ttl) => write(key, ttl !== undefined && ttl <= 0 ? null : value, ttl),

    delete: async (key) => write(key, null),

    /**
     * NOT atomic — KV has no primitive that makes it so. A concurrent reader can observe the
     * same value before the delete lands, so a single-use token could be consumed twice.
     *
     * Implemented rather than thrown because a future Better Auth may call it somewhere benign.
     * Today its one caller is the verification consume, which `verification.storeInDatabase:
     * true` keeps us off. The warning makes a regression of that setting visible in the logs.
     */
    getAndDelete: async (key) => {
      if (!warnedNonAtomicConsume) {
        warnedNonAtomicConsume = true
        console.warn(
          '[sonicjs/auth] SecondaryStorage.getAndDelete was called. Cloudflare KV cannot ' +
            'get-and-delete atomically, so a single-use value could be consumed twice under a ' +
            'race. Verification values are meant to use the D1 path — check that ' +
            'verification.storeInDatabase is still true in auth/config.ts.'
        )
      }
      const value = await kv.get(key)
      if (value !== null) await write(key, null)
      return value
    },

    /**
     * Throws by design. Its only caller is Better Auth's secondary-storage rate limiter, and a
     * rate limiter that silently under-counts fails open under exactly the load it exists for.
     * `auth/config.ts` sets `rateLimit.storage` explicitly so this is unreachable; if that ever
     * regresses, this fails loudly with an actionable message instead of Better Auth's own
     * "increment is not a function".
     */
    increment: async () => {
      throw new Error(
        '[sonicjs/auth] SecondaryStorage.increment is not implemented. Cloudflare KV has no ' +
          'atomic counter and caps writes at one per key per second, so a KV-backed rate ' +
          'limiter fails open. Set rateLimit.storage explicitly in auth/config.ts.'
      )
    },
  }
}

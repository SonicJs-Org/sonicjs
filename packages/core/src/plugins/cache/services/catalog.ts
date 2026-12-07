/**
 * URL Catalog — tracks cache-eligible API requests for smart pre-warming.
 * Per-isolate in-memory cache, with KV-backed persistence so all isolates
 * share the same catalog (cross-isolate visibility in the admin dashboard).
 */

interface KVLike {
  list(opts: { prefix: string; cursor?: string }): Promise<{ keys: { name: string }[]; list_complete?: boolean; cursor?: string }>
  get(keys: string[], type: 'json'): Promise<Map<string, unknown>>
  put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>
  delete(key: string): Promise<void>
}

interface CtxLike {
  waitUntil(p: Promise<unknown>): void
}

const MAX_CATALOG_SIZE = 500
const KV_TTL = 2_592_000 // 30 days
const KV_THROTTLE_MS = 30_000 // write at most once per 30s per key
const KV_PREFIX = '_catalog:'
// A Worker invocation gets 1000 KV operations; a bulk get of up to 100 keys counts as one.
const KV_OP_BUDGET = 900
const KV_BULK_GET = 100

export interface CatalogEntry {
  cacheKey: string
  collection: string | null
  path: string
  queryString: string
  hits: number
  misses: number
  staleServes: number
  lastSeen: number
  firstSeen: number
}

const catalog = new Map<string, CatalogEntry>()
const kvThrottle = new Map<string, number>() // cacheKey → last KV write ms

let globalKv: KVLike | null = null

export function setGlobalCatalogKv(kv: KVLike): void {
  globalKv = kv
}

export function recordCatalogRequest(opts: {
  cacheKey: string
  collection: string | null
  path: string
  queryString: string
  source: 'memory' | 'kv' | 'miss' | 'swr'
}): void {
  const { cacheKey, collection, path, queryString, source } = opts
  const now = Date.now()
  const existing = catalog.get(cacheKey)
  if (existing) {
    if (source === 'miss') existing.misses++
    else if (source === 'swr') existing.staleServes++
    else existing.hits++
    existing.lastSeen = now
    return
  }
  // Evict oldest entry when at capacity
  if (catalog.size >= MAX_CATALOG_SIZE) {
    let oldestKey = ''
    let oldestSeen = Infinity
    for (const [k, e] of catalog.entries()) {
      if (e.lastSeen < oldestSeen) { oldestSeen = e.lastSeen; oldestKey = k }
    }
    if (oldestKey) catalog.delete(oldestKey)
  }
  catalog.set(cacheKey, {
    cacheKey,
    collection,
    path,
    queryString,
    hits: source !== 'miss' && source !== 'swr' ? 1 : 0,
    misses: source === 'miss' ? 1 : 0,
    staleServes: source === 'swr' ? 1 : 0,
    lastSeen: now,
    firstSeen: now,
  })
}

/** Hash a cache key to a short fixed-length string safe for use as a KV key. */
async function kvSafeKey(cacheKey: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(cacheKey))
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 32)
}

/** Schedule a throttled KV write for the given cache key. Call after recordCatalogRequest().
 * Accepts a lazy getter so c.executionCtx is only evaluated when KV is actually configured —
 * callers that pass () => c.executionCtx won't throw in test environments where KV is absent. */
export function scheduleKvWrite(cacheKey: string, getCtx: () => CtxLike): void {
  if (!globalKv) return
  const entry = catalog.get(cacheKey)
  if (!entry) return
  const now = Date.now()
  if ((kvThrottle.get(cacheKey) ?? 0) > now - KV_THROTTLE_MS) return
  kvThrottle.set(cacheKey, now)
  const kv = globalKv
  getCtx().waitUntil(
    kvSafeKey(cacheKey).then(h => kv.put(`${KV_PREFIX}${h}`, JSON.stringify(entry), { expirationTtl: KV_TTL }))
  )
}

function mergeEntry(entry: CatalogEntry | null): void {
  if (!entry?.cacheKey) return
  const existing = catalog.get(entry.cacheKey)
  if (existing) {
    existing.hits = Math.max(existing.hits, entry.hits)
    existing.misses = Math.max(existing.misses, entry.misses)
    existing.staleServes = Math.max(existing.staleServes, entry.staleServes)
    existing.lastSeen = Math.max(existing.lastSeen, entry.lastSeen)
    existing.firstSeen = Math.min(existing.firstSeen, entry.firstSeen)
  } else {
    catalog.set(entry.cacheKey, entry)
  }
}

/** Keep the MAX_CATALOG_SIZE most recently seen entries, as recordCatalogRequest does. */
function trimCatalog(): void {
  if (catalog.size <= MAX_CATALOG_SIZE) return
  const oldestFirst = [...catalog.values()].sort((a, b) => a.lastSeen - b.lastSeen)
  for (const e of oldestFirst.slice(0, catalog.size - MAX_CATALOG_SIZE)) catalog.delete(e.cacheKey)
}

/** Load KV-persisted catalog entries, page by page within the KV operation budget, and merge them in. */
export async function loadKvCatalog(): Promise<void> {
  if (!globalKv) return
  const kv = globalKv
  let ops = 0
  try {
    let cursor: string | undefined
    do {
      const page = await kv.list({ prefix: KV_PREFIX, cursor })
      ops++
      const names = page.keys.map(k => k.name)
      for (let i = 0; i < names.length && ops < KV_OP_BUDGET; i += KV_BULK_GET) {
        const values = await kv.get(names.slice(i, i + KV_BULK_GET), 'json')
        ops++
        for (const value of values.values()) mergeEntry(value as CatalogEntry | null)
      }
      trimCatalog()
      cursor = page.list_complete ? undefined : page.cursor
    } while (cursor && ops < KV_OP_BUDGET)
  } catch (err) {
    console.error('[Catalog] KV load error:', err)
  }
}

/**
 * Delete KV-persisted catalog entries. KV has no bulk delete, so one call deletes at most
 * about KV_OP_BUDGET entries; `remaining` says whether another call is needed.
 */
export async function clearKvCatalog(): Promise<{ cleared: number; remaining: boolean }> {
  if (!globalKv) return { cleared: 0, remaining: false }
  const kv = globalKv
  let ops = 0
  let cleared = 0
  try {
    let cursor: string | undefined
    do {
      if (ops >= KV_OP_BUDGET) return { cleared, remaining: true }
      const page = await kv.list({ prefix: KV_PREFIX, cursor })
      ops++
      const batch = page.keys.slice(0, KV_OP_BUDGET - ops).map(k => k.name)
      const results = await Promise.allSettled(batch.map(name => kv.delete(name)))
      ops += batch.length
      const failed = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected')
      cleared += batch.length - failed.length
      if (failed[0]) {
        console.error('[Catalog] KV clear error:', failed[0].reason)
        return { cleared, remaining: true }
      }
      if (batch.length < page.keys.length) return { cleared, remaining: true }
      cursor = page.list_complete ? undefined : page.cursor
    } while (cursor)
  } catch (err) {
    console.error('[Catalog] KV clear error:', err)
    return { cleared, remaining: true }
  }
  return { cleared, remaining: false }
}

export function getCatalog(opts?: {
  collection?: string
  sortBy?: 'hits' | 'requests' | 'misses'
  limit?: number
}): CatalogEntry[] {
  let entries = Array.from(catalog.values())
  if (opts?.collection) entries = entries.filter(e => e.collection === opts.collection)
  const sortBy = opts?.sortBy ?? 'requests'
  entries.sort((a, b) => {
    if (sortBy === 'hits') return b.hits - a.hits
    if (sortBy === 'misses') return b.misses - a.misses
    return (b.hits + b.misses + b.staleServes) - (a.hits + a.misses + a.staleServes)
  })
  return entries.slice(0, opts?.limit ?? 100)
}

export function getCatalogStats() {
  const entries = Array.from(catalog.values())
  return {
    totalEntries: entries.length,
    totalHits: entries.reduce((s, e) => s + e.hits, 0),
    totalMisses: entries.reduce((s, e) => s + e.misses, 0),
    totalStale: entries.reduce((s, e) => s + e.staleServes, 0),
    collections: [...new Set(entries.map(e => e.collection).filter((c): c is string => c !== null))],
  }
}

export function clearCatalog(): void {
  catalog.clear()
}

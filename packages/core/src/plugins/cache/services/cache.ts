/**
 * Cache Service
 *
 * Three-tiered caching implementation:
 * 1. In-Memory Cache (fastest, region-specific)
 * 2. Cloudflare KV Cache (fast, global)
 * 3. Database (fallback, source of truth)
 */

import { CacheConfig, CacheStats, KvBudget, cachePatternToRegExp, generateCacheKey } from './cache-config.js'
import { getCurrentTrace, redactKey } from '../../../utils/request-trace'
import type { CacheOutcome } from '../../../utils/request-trace'

/** Report a cache lookup/store to the active request trace (no-op when none is active). */
function traceCacheOp(op: 'get' | 'getWithSource' | 'set', key: string, startMs: number | undefined, cache: CacheOutcome): void {
  if (startMs === undefined) return
  const trace = getCurrentTrace()
  if (!trace) return
  const label = redactKey(key)
  trace.record({
    kind: 'cache', op, label, fingerprint: `${op} ${label}`, tables: [], params: [],
    startMs, durationMs: trace.now() - startMs, cache,
  })
}

/**
 * Cache entry with metadata
 */
interface CacheEntry<T> {
  data: T
  timestamp: number
  expiresAt: number
  version: string
}

/**
 * In-memory cache store
 */
class MemoryCache {
  private cache: Map<string, CacheEntry<any>> = new Map()
  private maxSize: number = 50 * 1024 * 1024 // 50MB
  private currentSize: number = 0

  /**
   * Get item from memory cache
   */
  get<T>(key: string): T | null {
    const entry = this.cache.get(key)

    if (!entry) {
      return null
    }

    // Check expiration
    if (Date.now() > entry.expiresAt) {
      this.delete(key)
      return null
    }

    return entry.data as T
  }

  /**
   * Set item in memory cache
   */
  set<T>(key: string, value: T, ttl: number, version: string = 'v1'): void {
    const now = Date.now()
    const entry: CacheEntry<T> = {
      data: value,
      timestamp: now,
      expiresAt: now + (ttl * 1000),
      version
    }

    // Estimate size (rough approximation)
    const entrySize = JSON.stringify(entry).length * 2 // UTF-16

    // Check if we need to evict
    if (this.currentSize + entrySize > this.maxSize) {
      this.evictLRU(entrySize)
    }

    // Delete old entry if exists
    if (this.cache.has(key)) {
      this.delete(key)
    }

    this.cache.set(key, entry)
    this.currentSize += entrySize
  }

  /**
   * Delete item from memory cache
   */
  delete(key: string): boolean {
    const entry = this.cache.get(key)
    if (entry) {
      const entrySize = JSON.stringify(entry).length * 2
      this.currentSize -= entrySize
      return this.cache.delete(key)
    }
    return false
  }

  /**
   * Clear all items from memory cache
   */
  clear(): void {
    this.cache.clear()
    this.currentSize = 0
  }

  /**
   * Get cache statistics
   */
  getStats(): { size: number; count: number } {
    return {
      size: this.currentSize,
      count: this.cache.size
    }
  }

  /**
   * Evict least recently used items to make space
   */
  private evictLRU(neededSpace: number): void {
    // Sort by timestamp (oldest first)
    const entries = Array.from(this.cache.entries()).sort(
      (a, b) => a[1].timestamp - b[1].timestamp
    )

    let freedSpace = 0
    for (const [key, entry] of entries) {
      if (freedSpace >= neededSpace) break

      const entrySize = JSON.stringify(entry).length * 2
      this.delete(key)
      freedSpace += entrySize
    }
  }

  /**
   * Delete items matching a pattern
   */
  invalidatePattern(pattern: string): number {
    const regex = cachePatternToRegExp(pattern)

    let count = 0
    for (const key of this.cache.keys()) {
      if (regex.test(key)) {
        this.delete(key)
        count++
      }
    }

    return count
  }
}

/**
 * Cache result with source information
 */
export interface CacheResult<T> {
  data: T | null
  source: 'memory' | 'kv' | 'miss'
  hit: boolean
  timestamp?: number
  ttl?: number
}

/**
 * How long a freshly written KV key may be missing from `KVNamespace.list()`. Cloudflare documents
 * KV as eventually consistent (up to ~60s globally); keep a margin on top of that.
 */
const KV_LIST_LAG_MS = 90_000

/** Hard cap on tracked recent KV writes per isolate. */
const MAX_RECENT_KV_WRITES = 500

/** An invocation gets 1000 KV operations; a write clears two sets of API lists and needs some to spare. */
const KV_INVALIDATE_BUDGET = 400

/**
 * Main cache service with multi-tier support
 */
export class CacheService {
  private memoryCache: MemoryCache
  private config: CacheConfig
  private stats: CacheStats
  private kvNamespace?: KVNamespace
  /**
   * KV keys this isolate wrote recently (key -> epoch ms of the put).
   *
   * `invalidate()` discovers KV keys through `KVNamespace.list()`, which is eventually
   * consistent: a key `put` a moment ago is routinely absent from the listing, so it escapes
   * invalidation and keeps serving stale data for the full TTL (and repopulates the memory tier
   * on the next read). This map lets invalidation also delete the keys we know we just wrote,
   * without depending on the listing. See KV_LIST_LAG_MS.
   */
  private recentKvWrites = new Map<string, number>()

  constructor(config: CacheConfig, kvNamespace?: KVNamespace) {
    this.memoryCache = new MemoryCache()
    this.config = config
    this.kvNamespace = kvNamespace
    this.stats = {
      memoryHits: 0,
      memoryMisses: 0,
      kvHits: 0,
      kvMisses: 0,
      dbHits: 0,
      totalRequests: 0,
      hitRate: 0,
      memorySize: 0,
      entryCount: 0
    }
  }

  /** Wire (or re-wire) the KV namespace — called by setGlobalKVNamespace to backfill instances created before bootstrap ran. */
  setKvNamespace(kv: KVNamespace): void {
    this.kvNamespace = kv
  }

  /**
   * Get value from cache (tries memory first, then KV)
   */
  async get<T>(key: string): Promise<T | null> {
    const traceStart = getCurrentTrace()?.now()
    this.stats.totalRequests++

    // Try memory cache first (Tier 1)
    if (this.config.memoryEnabled) {
      const memoryValue = this.memoryCache.get<T>(key)
      if (memoryValue !== null) {
        this.stats.memoryHits++
        this.updateHitRate()
        traceCacheOp('get', key, traceStart, 'hit:memory')
        return memoryValue
      }
      this.stats.memoryMisses++
    }

    // Try KV cache (Tier 2)
    if (this.config.kvEnabled && this.kvNamespace) {
      try {
        const kvValue = await this.kvNamespace.get(key, 'json')
        if (kvValue !== null) {
          this.stats.kvHits++

          // Populate memory cache for faster subsequent access
          if (this.config.memoryEnabled) {
            this.memoryCache.set(key, kvValue as T, this.config.ttl, this.config.version)
          }

          this.updateHitRate()
          traceCacheOp('get', key, traceStart, 'hit:kv')
          return kvValue as T
        }
        this.stats.kvMisses++
      } catch (error) {
        console.error('KV cache read error:', error)
        this.stats.kvMisses++
      }
    }

    this.updateHitRate()
    traceCacheOp('get', key, traceStart, 'miss')
    return null
  }

  /**
   * Get value from cache with source information
   */
  async getWithSource<T>(key: string): Promise<CacheResult<T>> {
    const traceStart = getCurrentTrace()?.now()
    this.stats.totalRequests++

    // Try memory cache first (Tier 1)
    if (this.config.memoryEnabled) {
      const memoryValue = this.memoryCache.get<T>(key)
      if (memoryValue !== null) {
        this.stats.memoryHits++
        this.updateHitRate()
        traceCacheOp('getWithSource', key, traceStart, 'hit:memory')

        const entry = await this.getEntry<T>(key)
        return {
          data: memoryValue,
          source: 'memory',
          hit: true,
          timestamp: entry?.timestamp,
          ttl: entry?.ttl
        }
      }
      this.stats.memoryMisses++
    }

    // Try KV cache (Tier 2)
    if (this.config.kvEnabled && this.kvNamespace) {
      try {
        const kvValue = await this.kvNamespace.get(key, 'json')
        if (kvValue !== null) {
          this.stats.kvHits++

          // Populate memory cache for faster subsequent access
          if (this.config.memoryEnabled) {
            this.memoryCache.set(key, kvValue as T, this.config.ttl, this.config.version)
          }

          this.updateHitRate()
          traceCacheOp('getWithSource', key, traceStart, 'hit:kv')
          return {
            data: kvValue as T,
            source: 'kv',
            hit: true
          }
        }
        this.stats.kvMisses++
      } catch (error) {
        console.error('KV cache read error:', error)
        this.stats.kvMisses++
      }
    }

    this.updateHitRate()
    traceCacheOp('getWithSource', key, traceStart, 'miss')
    return {
      data: null,
      source: 'miss',
      hit: false
    }
  }

  /**
   * Set value in cache (stores in both memory and KV)
   */
  async set<T>(
    key: string,
    value: T,
    customConfig?: Partial<CacheConfig>
  ): Promise<void> {
    const traceStart = getCurrentTrace()?.now()
    const config = { ...this.config, ...customConfig }

    // Store in memory cache (Tier 1)
    if (config.memoryEnabled) {
      this.memoryCache.set(key, value, config.ttl, config.version)
    }

    // Store in KV cache (Tier 2)
    if (config.kvEnabled && this.kvNamespace) {
      try {
        // Cloudflare KV requires minimum 60s TTL and enforces a maximum of 30 days
        // (2,592,000s). Clamp to both bounds silently.
        const KV_MAX_TTL = 2_592_000
        await this.kvNamespace.put(key, JSON.stringify(value), {
          expirationTtl: Math.min(Math.max(config.ttl, 60), KV_MAX_TTL)
        })
        await this.rememberKvWrite(key)
      } catch (error) {
        console.error('KV cache write error:', error)
      }
    }
    traceCacheOp('set', key, traceStart, null)
  }

  /**
   * Delete value from cache (removes from both memory and KV)
   */
  async delete(key: string): Promise<void> {
    // Delete from memory (Tier 1)
    if (this.config.memoryEnabled) {
      this.memoryCache.delete(key)
    }

    // Delete from KV (Tier 2)
    if (this.config.kvEnabled && this.kvNamespace) {
      try {
        const writtenAt = this.recentKvWrites.get(key)
        await this.kvNamespace.delete(key)
        this.forgetKvWrite(key, writtenAt)
      } catch (error) {
        console.error('KV cache delete error:', error)
      }
    }
  }

  /**
   * Clear all cache entries for this namespace
   */
  async clear(): Promise<void> {
    if (this.config.memoryEnabled) {
      this.memoryCache.clear()
    }

    // Reset stats
    this.stats = {
      memoryHits: 0,
      memoryMisses: 0,
      kvHits: 0,
      kvMisses: 0,
      dbHits: 0,
      totalRequests: 0,
      hitRate: 0,
      memorySize: 0,
      entryCount: 0
    }
  }

  /**
   * Invalidate cache entries matching a pattern
   */
  async invalidate(pattern: string, budget: KvBudget = { ops: KV_INVALIDATE_BUDGET }): Promise<number> {
    let count = 0

    // Invalidate from memory (Tier 1)
    if (this.config.memoryEnabled) {
      count += this.memoryCache.invalidatePattern(pattern)
    }

    // Invalidate from KV (Tier 2)
    // Note: KV doesn't support pattern matching, so we need to list all keys
    // This is expensive and should be used sparingly
    if (this.config.kvEnabled && this.kvNamespace) {
      try {
        const regex = cachePatternToRegExp(pattern)

        // List only keys starting with the pattern's text before its first wildcard (never less
        // than the namespace), so a write doesn't page through the whole namespace.
        const namespacePrefix = this.config.namespace + ':'
        const wildcard = pattern.search(/[*?]/)
        const literal = wildcard === -1 ? pattern : pattern.slice(0, wildcard)
        const prefix = literal.startsWith(namespacePrefix) ? literal : namespacePrefix
        const kv = this.kvNamespace
        const deleted = new Set<string>()
        const deleteKeys = async (keys: string[]) => {
          budget.ops -= keys.length
          const marks = keys.map(k => this.recentKvWrites.get(k))
          const results = await Promise.allSettled(keys.map(k => kv.delete(k)))
          results.forEach((r, i) => {
            if (r.status === 'rejected') {
              budget.incomplete = true
              return console.error('KV cache invalidation error:', r.reason)
            }
            this.forgetKvWrite(keys[i]!, marks[i])
            deleted.add(keys[i]!)
          })
        }

        // `list()` lags behind `put()`, so first delete matching keys this isolate wrote recently:
        // the listing may not show them yet, and a read right after this write is likely to hit them.
        // These always run (at most MAX_RECENT_KV_WRITES); what they cost comes off the listing.
        const recentMatches = () => [...this.recentKvWrites.keys()].filter(k => regex.test(k))
        await deleteKeys(recentMatches())

        let cursor: string | undefined
        try {
          do {
            if (budget.ops <= 0) { budget.incomplete = true; break }
            budget.ops--
            const list = await kv.list({ prefix, cursor })
            const matches = list.keys.map(k => k.name).filter(name => regex.test(name))
            const batch = matches.slice(0, budget.ops)
            await deleteKeys(batch)
            if (batch.length < matches.length) { budget.incomplete = true; break }
            cursor = list.list_complete ? undefined : list.cursor
          } while (cursor)
        } catch (error) {
          budget.incomplete = true
          console.error('KV cache invalidation error:', error)
        }

        // A read that started before the write may have cached its old result during the listing.
        if (this.config.memoryEnabled) count += this.memoryCache.invalidatePattern(pattern)
        await deleteKeys(recentMatches())
        count += deleted.size

        if (budget.incomplete) {
          console.warn(`[Cache] invalidate(${pattern}) may have left KV entries; they expire by TTL`)
        }
        await this.pruneRecentKvWrites()
      } catch (error) {
        budget.incomplete = true
        console.error('KV cache invalidation error:', error)
      }
    }

    return count
  }

  private async rememberKvWrite(key: string): Promise<void> {
    this.recentKvWrites.set(key, Date.now())
    // Bound the map between invalidations on a write-heavy, never-invalidated namespace.
    if (this.recentKvWrites.size > MAX_RECENT_KV_WRITES) await this.pruneRecentKvWrites()
  }

  /**
   * Drop a write marker only if it is unchanged since `writtenAt` was read, so a newer `set()`
   * that raced with an in-flight delete keeps its marker.
   */
  private forgetKvWrite(key: string, writtenAt: number | undefined): void {
    if (writtenAt !== undefined && this.recentKvWrites.get(key) === writtenAt) {
      this.recentKvWrites.delete(key)
    }
  }

  private async pruneRecentKvWrites(): Promise<void> {
    const cutoff = Date.now() - KV_LIST_LAG_MS
    for (const [key, at] of this.recentKvWrites) {
      if (at < cutoff) this.recentKvWrites.delete(key)
    }
    // Still over cap (write-heavy, nothing expired): these markers are still inside the list()
    // lag window, so forgetting them would leave a possibly-unlisted stale key in KV for the
    // whole TTL. Delete the KV entry itself before dropping the marker.
    const excess = this.recentKvWrites.size - MAX_RECENT_KV_WRITES
    if (excess > 0) {
      const oldest = [...this.recentKvWrites].sort((a, b) => a[1] - b[1]).slice(0, excess)
      for (const [key] of oldest) this.recentKvWrites.delete(key)
      if (this.kvNamespace) {
        const kv = this.kvNamespace
        await Promise.all(
          oldest.map(async ([key]) => {
            try {
              await kv.delete(key)
            } catch (error) {
              console.error('KV cache eviction delete error:', error)
            }
          })
        )
      }
    }
  }

  /**
   * Invalidate cache entries matching a pattern (alias for invalidate)
   */
  async invalidatePattern(pattern: string): Promise<number> {
    return this.invalidate(pattern)
  }

  /**
   * Get cache statistics
   */
  getStats(): CacheStats {
    const memStats = this.memoryCache.getStats()

    return {
      ...this.stats,
      memorySize: memStats.size,
      entryCount: memStats.count
    }
  }

  /**
   * Update hit rate calculation
   */
  private updateHitRate(): void {
    const totalHits = this.stats.memoryHits + this.stats.kvHits + this.stats.dbHits
    this.stats.hitRate = this.stats.totalRequests > 0
      ? (totalHits / this.stats.totalRequests) * 100
      : 0
  }

  /**
   * Generate a cache key using the configured namespace
   */
  generateKey(type: string, identifier: string): string {
    return generateCacheKey(
      this.config.namespace,
      type,
      identifier,
      this.config.version
    )
  }

  /**
   * Warm cache with multiple entries
   */
  async warmCache<T>(entries: Array<{ key: string; value: T }>): Promise<void> {
    for (const entry of entries) {
      await this.set(entry.key, entry.value)
    }
  }

  /**
   * Check if a key exists in cache
   */
  async has(key: string): Promise<boolean> {
    const value = await this.get(key)
    return value !== null
  }

  /**
   * Get multiple values at once
   */
  async getMany<T>(keys: string[]): Promise<Map<string, T>> {
    const results = new Map<string, T>()

    for (const key of keys) {
      const value = await this.get<T>(key)
      if (value !== null) {
        results.set(key, value)
      }
    }

    return results
  }

  /**
   * Set multiple values at once
   */
  async setMany<T>(
    entries: Array<{ key: string; value: T }>,
    customConfig?: Partial<CacheConfig>
  ): Promise<void> {
    for (const entry of entries) {
      await this.set(entry.key, entry.value, customConfig)
    }
  }

  /**
   * Delete multiple keys at once
   */
  async deleteMany(keys: string[]): Promise<void> {
    for (const key of keys) {
      await this.delete(key)
    }
  }

  /**
   * Get or set pattern - fetch from cache or compute if not found
   */
  async getOrSet<T>(
    key: string,
    fetcher: () => Promise<T>,
    customConfig?: Partial<CacheConfig>
  ): Promise<T> {
    // Try to get from cache
    const cached = await this.get<T>(key)
    if (cached !== null) {
      return cached
    }

    // Fetch from source
    const value = await fetcher()

    // Store in cache
    await this.set(key, value, customConfig)

    return value
  }

  /**
   * List all cache keys with metadata
   */
  async listKeys(): Promise<Array<{ key: string; size: number; expiresAt: number; age: number }>> {
    const keys: Array<{ key: string; size: number; expiresAt: number; age: number }> = []

    // Get keys from memory cache
    if (this.config.memoryEnabled) {
      const cache = (this.memoryCache as any).cache as Map<string, CacheEntry<any>>
      for (const [key, entry] of cache.entries()) {
        const size = JSON.stringify(entry).length * 2
        const age = Date.now() - entry.timestamp
        keys.push({
          key,
          size,
          expiresAt: entry.expiresAt,
          age
        })
      }
    }

    // Sort by age (newest first)
    return keys.sort((a, b) => a.age - b.age)
  }

  /**
   * Get cache entry with full metadata
   */
  async getEntry<T>(key: string): Promise<{
    data: T
    timestamp: number
    expiresAt: number
    ttl: number
    size: number
  } | null> {
    if (!this.config.memoryEnabled) {
      return null
    }

    const cache = (this.memoryCache as any).cache as Map<string, CacheEntry<any>>
    const entry = cache.get(key)

    if (!entry) {
      return null
    }

    // Check expiration
    if (Date.now() > entry.expiresAt) {
      await this.delete(key)
      return null
    }

    const size = JSON.stringify(entry).length * 2
    const ttl = Math.max(0, entry.expiresAt - Date.now()) / 1000

    return {
      data: entry.data as T,
      timestamp: entry.timestamp,
      expiresAt: entry.expiresAt,
      ttl,
      size
    }
  }
}

/**
 * Create a cache service instance with configuration
 */
export function createCacheService(config: CacheConfig, kvNamespace?: KVNamespace): CacheService {
  return new CacheService(config, kvNamespace)
}

/**
 * Global cache instances by namespace (singleton pattern)
 */
const cacheInstances = new Map<string, CacheService>()
let globalKVNamespace: KVNamespace | undefined

/**
 * Set global KV namespace for all cache instances
 */
export function setGlobalKVNamespace(kvNamespace: KVNamespace): void {
  globalKVNamespace = kvNamespace
  // Backfill any instances that were created before KV was wired (e.g. because
  // getCacheService was called during module initialisation, before the first
  // request reached the bootstrap middleware that calls this function).
  for (const instance of cacheInstances.values()) {
    instance.setKvNamespace(kvNamespace)
  }
}

/**
 * Get or create a cache service for a namespace
 */
export function getCacheService(config: CacheConfig, kvNamespace?: KVNamespace): CacheService {
  const key = config.namespace

  if (!cacheInstances.has(key)) {
    // Use provided KV namespace or global one
    const kv = kvNamespace || globalKVNamespace
    cacheInstances.set(key, new CacheService(config, kv))
  }

  return cacheInstances.get(key)!
}

/**
 * Clear all cache instances
 */
export async function clearAllCaches(): Promise<void> {
  for (const cache of cacheInstances.values()) {
    await cache.clear()
  }
}

/**
 * Get stats from all cache instances
 */
export function getAllCacheStats(): Record<string, CacheStats> {
  const stats: Record<string, CacheStats> = {}

  for (const [namespace, cache] of cacheInstances.entries()) {
    stats[namespace] = cache.getStats()
  }

  return stats
}

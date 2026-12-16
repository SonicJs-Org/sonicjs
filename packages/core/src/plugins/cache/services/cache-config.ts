/**
 * Cache Configuration
 *
 * Defines cache configurations for different entity types
 */

export interface CacheConfig {
  ttl: number              // Time-to-live in seconds
  kvEnabled: boolean       // Use KV cache tier
  memoryEnabled: boolean   // Use in-memory cache tier
  namespace: string        // Cache namespace/prefix
  invalidateOn: string[]   // Events that invalidate this cache
  version?: string         // Cache version for busting
}

export interface CacheStats {
  memoryHits: number
  memoryMisses: number
  kvHits: number
  kvMisses: number
  dbHits: number
  totalRequests: number
  hitRate: number
  memorySize: number
  entryCount: number
}

/**
 * Default cache configurations by entity type
 */
export const CACHE_CONFIGS: Record<string, CacheConfig> = {
  // Content (high read, low write)
  content: {
    ttl: 3600,              // 1 hour
    kvEnabled: true,
    memoryEnabled: true,
    namespace: 'content',
    invalidateOn: ['content.update', 'content.delete', 'content.publish'],
    version: 'v1'
  },

  // User data (medium read, medium write)
  user: {
    ttl: 900,               // 15 minutes
    kvEnabled: true,
    memoryEnabled: true,
    namespace: 'user',
    invalidateOn: ['user.update', 'user.delete', 'auth.login'],
    version: 'v1'
  },

  // Configuration (high read, very low write)
  config: {
    ttl: 7200,              // 2 hours
    kvEnabled: true,
    memoryEnabled: true,
    namespace: 'config',
    invalidateOn: ['config.update', 'plugin.activate', 'plugin.deactivate'],
    version: 'v1'
  },

  // Media metadata (high read, low write)
  media: {
    ttl: 3600,              // 1 hour
    kvEnabled: true,
    memoryEnabled: true,
    namespace: 'media',
    invalidateOn: ['media.upload', 'media.delete', 'media.update'],
    version: 'v1'
  },

  // API responses (very high read, low write)
  api: {
    ttl: 300,               // 5 minutes
    kvEnabled: true,
    memoryEnabled: true,
    namespace: 'api',
    invalidateOn: ['content.update', 'content.publish'],
    version: 'v1'
  },

  // Session data (very high read, medium write)
  session: {
    ttl: 1800,              // 30 minutes
    kvEnabled: false,       // Only in-memory for sessions
    memoryEnabled: true,
    namespace: 'session',
    invalidateOn: ['auth.logout'],
    version: 'v1'
  },

  // Plugin data
  plugin: {
    ttl: 3600,              // 1 hour
    kvEnabled: true,
    memoryEnabled: true,
    namespace: 'plugin',
    invalidateOn: ['plugin.activate', 'plugin.deactivate', 'plugin.update'],
    version: 'v1'
  },

  // Collections/schema
  collection: {
    ttl: 7200,              // 2 hours
    kvEnabled: true,
    memoryEnabled: true,
    namespace: 'collection',
    invalidateOn: ['collection.update', 'collection.delete'],
    version: 'v1'
  }
}

/**
 * Get cache configuration for a specific namespace
 */
export function getCacheConfig(namespace: string): CacheConfig {
  return CACHE_CONFIGS[namespace] || {
    ttl: 3600,
    kvEnabled: true,
    memoryEnabled: true,
    namespace,
    invalidateOn: [],
    version: 'v1'
  }
}

/**
 * Generate a cache key with consistent format
 * Format: {namespace}:{type}:{identifier}:{version}
 */
/** Maximum KV key length enforced by Cloudflare (bytes). */
const KV_MAX_KEY_LENGTH = 512

/**
 * Fast non-cryptographic 53-bit hash of a string (cyrb53 by bryc).
 * Used to shorten cache keys that would exceed the KV 512-byte limit while
 * remaining effectively collision-free for the identifier values we store.
 */
function hashIdentifier(str: string): string {
  let h1 = 0xdeadbeef, h2 = 0x41c6ce57
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i)
    h1 = Math.imul(h1 ^ ch, 2654435761)
    h2 = Math.imul(h2 ^ ch, 1597334677)
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909)
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909)
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16).padStart(14, '0')
}

export function generateCacheKey(
  namespace: string,
  type: string,
  identifier: string,
  version?: string
): string {
  const v = version || getCacheConfig(namespace).version || 'v1'
  const full = `${namespace}:${type}:${identifier}:${v}`
  if (byteLength(full) <= KV_MAX_KEY_LENGTH) return full
  // Identifier exceeds KV key limit — hash it to a 14-hex-char digest.
  // Short keys are unchanged so existing KV entries are not invalidated.
  // A leading `name:` segment (e.g. the collection) stays readable so `type:name:*` invalidation still matches.
  const hashed = `h:${hashIdentifier(identifier)}:${v}`
  const head = /^[^:"{]+:/.exec(identifier)?.[0] ?? ''
  const withHead = `${namespace}:${type}:${head}${hashed}`
  return byteLength(withHead) <= KV_MAX_KEY_LENGTH ? withHead : `${namespace}:${type}:${hashed}`
}

const encoder = new TextEncoder()

function byteLength(s: string): number {
  return encoder.encode(s).length
}

/**
 * Parse a cache key back into its components. The identifier may itself contain `:`.
 */
export function parseCacheKey(key: string): {
  namespace: string
  type: string
  identifier: string
  version: string
} | null {
  const parts = key.split(':')
  if (parts.length < 4) {
    return null
  }

  return {
    namespace: parts[0] || '',
    type: parts[1] || '',
    identifier: parts.slice(2, -1).join(':'),
    version: parts[parts.length - 1] || ''
  }
}

/**
 * Generate a hash for complex query parameters
 */
export function hashQueryParams(params: Record<string, any>): string {
  // Sort keys for consistent hashing
  const sortedKeys = Object.keys(params).sort()
  const normalized = sortedKeys.map(key => `${key}=${params[key]}`).join('&')

  // Simple hash function (for better performance, consider using crypto)
  let hash = 0
  for (let i = 0; i < normalized.length; i++) {
    const char = normalized.charCodeAt(i)
    hash = ((hash << 5) - hash) + char
    hash = hash & hash // Convert to 32-bit integer
  }

  return Math.abs(hash).toString(36)
}

/**
 * Turn an invalidation pattern (`*` = any run, `?` = one character) into a RegExp. Other characters
 * match themselves, so a collection name with `.` or `(` neither over-matches nor throws.
 */
export function cachePatternToRegExp(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&')
  return new RegExp('^' + escaped.replace(/\*/g, '.*').replace(/\?/g, '.') + '$')
}

/**
 * KV operations (lists and deletes) an `invalidate()` may still spend. Pass one object to several
 * calls to share it; `incomplete` is set when matching keys may be left (budget spent or a KV error).
 */
export interface KvBudget {
  ops: number
  incomplete?: boolean
}

/** For a request that only clears caches, so it can use most of the invocation's allowance. */
export const KV_ADMIN_INVALIDATE_BUDGET = 900

/**
 * Create a pattern for cache invalidation
 */
export function createCachePattern(
  namespace: string,
  type?: string,
  identifier?: string
): string {
  let pattern = namespace
  if (type) pattern += `:${type}`
  if (identifier) pattern += `:${identifier}`
  return pattern + ':*'
}

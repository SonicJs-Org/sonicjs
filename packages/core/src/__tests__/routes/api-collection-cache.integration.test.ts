// @ts-nocheck
// Integration test for per-collection cache TTL on GET /api/:collection.
// Mounts real apiRoutes over real SQLite (D1 shim), registers a collection with a
// `cache: { enabled, ttl }` override, and asserts MISS → HIT plus the custom TTL header.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { Hono } from 'hono'
import { createTestD1 } from '../utils/d1-sqlite'
import { DocumentsService } from '../../services/documents'
import { getCollectionRegistry } from '../../services/collection-registry'
import { clearAllCacheInstances } from '../../services/cache'

// isPluginActive returns true so the route's `cacheEnabled` middleware turns caching on.
vi.mock('../../middleware', () => ({
  optionalAuth: () => async (_c: any, next: any) => next(),
  isPluginActive: async () => true,
  requireAuth: () => async (_c: any, next: any) => next(),
  requireRole: () => async (_c: any, next: any) => next(),
}))

import apiRoutes from '../../routes/api'

function buildApp(db: any) {
  const app = new Hono()
  app.use('*', async (c, next) => {
    ;(c as any).env = { DB: db }
    c.set('startTime', Date.now())
    if (c.req.header('x-test-role')) c.set('user', { userId: 'u1', email: 'u1@example.com', role: c.req.header('x-test-role') })
    await next()
  })
  app.route('/api', apiRoutes)
  return app
}

describe('GET /api/:collection — per-collection cache TTL', () => {
  let db: any
  let app: any

  beforeEach(async () => {
    await clearAllCacheInstances()
    getCollectionRegistry().clear()
    getCollectionRegistry().register([
      {
        name: 'blog_post',
        displayName: 'Blog Post',
        slug: 'blog-posts',
        schema: { type: 'object', properties: { title: { type: 'string' } } },
        isActive: true,
        managed: true,
        cache: { enabled: true, ttl: 600 },
      },
      {
        name: 'no_cache_thing',
        displayName: 'No Cache Thing',
        slug: 'no-cache-things',
        schema: { type: 'object', properties: { title: { type: 'string' } } },
        isActive: true,
        managed: true,
        cache: { enabled: false },
      },
    ])

    db = createTestD1()
    const svc = new DocumentsService(db, { tenantId: 'default', queryableFields: [] })
    await svc.create({ typeId: 'blog_post', tenantId: 'default', title: 'Post One', slug: 'post-one', data: {}, publishOnCreate: true })
    await svc.create({ typeId: 'blog_post', tenantId: 'default', title: 'Post Two', slug: 'post-two', data: {}, publishOnCreate: true })
    await svc.create({ typeId: 'no_cache_thing', tenantId: 'default', title: 'Uncached', slug: 'uncached', data: {}, publishOnCreate: true })

    app = buildApp(db)
  })

  afterEach(() => {
    db.close()
    getCollectionRegistry().clear()
  })

  it('first call is a MISS, second call is a HIT (cache wired up)', async () => {
    const first = await app.request('/api/blog-posts')
    expect(first.status).toBe(200)
    expect(first.headers.get('X-Cache-Status')).toBe('MISS')
    expect(first.headers.get('X-Cache-TTL')).toBe('600')

    const firstBody = await first.json()
    expect(firstBody.data.map((d: any) => d.slug).sort()).toEqual(['post-one', 'post-two'])

    const second = await app.request('/api/blog-posts')
    expect(second.status).toBe(200)
    expect(second.headers.get('X-Cache-Status')).toBe('HIT')

    const secondBody = await second.json()
    expect(secondBody.data.map((d: any) => d.slug).sort()).toEqual(['post-one', 'post-two'])
    expect(secondBody.meta.cache?.hit).toBe(true)
  })

  it('writes are visible to the plugin stats registry (admin dashboard source)', async () => {
    const { getAllCacheStats } = await import('../../plugins/cache/services/cache')
    await app.request('/api/blog-posts')
    await app.request('/api/blog-posts')

    const stats = getAllCacheStats() as Record<string, any>
    expect(stats.api).toBeDefined()
    // Two reads, both for the same key → 1 miss + 1 hit, entryCount stays at 1.
    expect(stats.api.entryCount).toBeGreaterThanOrEqual(1)
    expect(stats.api.memoryHits + stats.api.kvHits).toBeGreaterThanOrEqual(1)
  })

  // Writes clear lists with the collection name, so a list read by slug or with a long query must still be cleared.
  async function invalidateLikeWrites() {
    const { getCacheService, CACHE_CONFIGS } = await import('../../services/cache')
    await getCacheService(CACHE_CONFIGS.api).invalidate('api:collection-content-filtered:blog_post:*')
  }

  it('/api/collections/:collection/content lists the same items by slug and by name', async () => {
    const h = { 'Cache-Control': 'no-cache' }
    const bySlug = await (await app.request('/api/collections/blog-posts/content', { headers: h })).json()
    const byName = await (await app.request('/api/collections/blog_post/content', { headers: h })).json()
    expect(bySlug.data.map((d: any) => d.slug).sort()).toEqual(['post-one', 'post-two'])
    expect(bySlug.data).toEqual(byName.data)
    expect(bySlug.data.every((d: any) => d.collectionId === 'blog_post')).toBe(true)
  })

  it('a write clears a list cached under the collection slug', async () => {
    await app.request('/api/blog-posts')
    expect((await app.request('/api/blog-posts')).headers.get('X-Cache-Status')).toBe('HIT')

    await invalidateLikeWrites()

    expect((await app.request('/api/blog-posts')).headers.get('X-Cache-Status')).toBe('MISS')
  })

  it('a write clears a list whose cache key is long enough to be hashed', async () => {
    const qs = `?where[title][not_equals]=${'z'.repeat(300)}&sort=${encodeURIComponent('[{"field":"title","order":"desc"}]')}`
    const url = `/api/collections/blog_post/content${qs}`
    expect((await app.request(url)).status).toBe(200)
    expect((await app.request(url)).headers.get('X-Cache-Status')).toBe('HIT')

    await invalidateLikeWrites()

    expect((await app.request(url)).headers.get('X-Cache-Status')).toBe('MISS')
  })

  it('honors collection override cache.enabled=false (always MISS, never sets cache)', async () => {
    const first = await app.request('/api/no-cache-things')
    const second = await app.request('/api/no-cache-things')
    expect(first.headers.get('X-Cache-Status')).toBe('MISS')
    expect(second.headers.get('X-Cache-Status')).toBe('MISS')
  })

  it('creating an item through POST /api/:collection clears both cached lists', async () => {
    const { DocumentTypeRegistry } = await import('../../services/document-type-registry')
    await new DocumentTypeRegistry(db).register({
      id: 'blog_post', name: 'blog_post', displayName: 'Blog Post', description: '', source: 'system',
      schema: { type: 'object' }, queryableFields: [],
      settings: { baseGrants: { public: ['read'], admin: ['read', 'create', 'update', 'delete', 'publish', 'manage'] } },
    })
    const long = `/api/collections/blog-posts/content?where[title][not_equals]=${'z'.repeat(300)}`
    for (const url of ['/api/blog-posts', long]) {
      await app.request(url)
      expect((await app.request(url)).headers.get('X-Cache-Status')).toBe('HIT')
    }

    const created = await app.request('/api/blog-posts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-role': 'admin' },
      body: JSON.stringify({ title: 'Post Three', status: 'published' }),
    })
    expect(created.status).toBe(201)

    for (const url of ['/api/blog-posts', long]) {
      const res = await app.request(url)
      expect(res.headers.get('X-Cache-Status')).toBe('MISS')
      expect((await res.json()).data.map((d: any) => d.title)).toContain('Post Three')
    }
  })

  // Both list routes share a cache key, so the nested route must apply the same override.
  it('/api/collections/:collection/content applies the collection TTL and cache.enabled=false', async () => {
    const first = await app.request('/api/collections/blog-posts/content')
    expect(first.headers.get('X-Cache-Status')).toBe('MISS')
    expect(first.headers.get('X-Cache-TTL')).toBe('600')
    const hit = await app.request('/api/blog-posts')
    expect(hit.headers.get('X-Cache-Status')).toBe('HIT')
    expect(Number(hit.headers.get('X-Cache-TTL'))).toBeGreaterThan(300)

    await app.request('/api/collections/no-cache-things/content')
    expect((await app.request('/api/collections/no-cache-things/content')).headers.get('X-Cache-Status')).toBe('MISS')
  })
})

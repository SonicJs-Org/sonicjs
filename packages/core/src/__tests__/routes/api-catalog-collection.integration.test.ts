// @ts-nocheck
// The URL catalog records the collection name for list requests, whether the URL used the name or the slug.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { Hono } from 'hono'
import { createTestD1 } from '../utils/d1-sqlite'
import { getCollectionRegistry } from '../../services/collection-registry'
import { clearAllCacheInstances } from '../../services/cache'
import { clearCatalog, getCatalog, getCatalogStats } from '../../plugins/cache/services/catalog'

vi.mock('../../middleware', () => ({
  optionalAuth: () => async (_c: any, next: any) => next(),
  isPluginActive: async () => true,
  requireAuth: () => async (_c: any, next: any) => next(),
  requireRole: () => async (_c: any, next: any) => next(),
}))

import apiRoutes from '../../routes/api'

describe('URL catalog collection for list requests', () => {
  let db: any
  let app: any

  beforeEach(async () => {
    await clearAllCacheInstances()
    clearCatalog()
    getCollectionRegistry().clear()
    getCollectionRegistry().register([
      {
        name: 'blog_post',
        displayName: 'Blog Post',
        slug: 'blog-posts',
        schema: { type: 'object', properties: { title: { type: 'string' } } },
        isActive: true,
        managed: true,
      },
    ])
    db = createTestD1()
    app = new Hono()
    app.use('*', async (c, next) => {
      ;(c as any).env = { DB: db }
      await next()
    })
    app.route('/api', apiRoutes)
  })

  afterEach(() => {
    db.close()
    getCollectionRegistry().clear()
  })

  it('records the collection name for requests by slug and by name', async () => {
    for (const url of ['/api/blog-posts', '/api/blog_post', '/api/collections/blog-posts/content', '/api/collections/blog_post/content']) {
      expect((await app.request(url)).status).toBe(200)
    }

    const entries = getCatalog({ limit: 100 })
    expect(entries.length).toBeGreaterThan(0)
    expect(entries.every(e => e.collection === 'blog_post')).toBe(true)
    expect(getCatalogStats().collections).toEqual(['blog_post'])
    expect(getCatalog({ collection: 'blog_post', limit: 100 })).toEqual(entries)
  })
})

// @ts-nocheck
// Integration tests for the programmatic content CRUD API flipped to documents (legacy content
// decommission). Mounts the real apiContentCrudRoutes over real SQLite (collections + documents)
// with auth stubbed: POST creates a document, GET /:id resolves by root id, PUT saves a draft +
// syncs publish, DELETE soft-deletes, and duplicate slugs are rejected.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { Hono } from 'hono'
import { createTestD1 } from '../utils/d1-sqlite'
import { bootstrapDocumentTypes } from '../../services/document-types-seed'

vi.mock('../../middleware', () => ({
  requireAuth: () => async (c: any, next: any) => { c.set('user', { userId: 'u1', email: 'a@b.c', role: 'admin' }); await next() },
  requireRole: () => async (_c: any, next: any) => next(),
  // GET /:id is public (optionalAuth). Leave the caller anonymous so it resolves the published row.
  optionalAuth: () => async (_c: any, next: any) => next(),
}))

import apiContentCrudRoutes from '../../routes/api-content-crud'
import { getCollectionRegistry, resetCollectionRegistry } from '../../services/collection-registry'
import { HookSystemImpl } from '../../plugins/hook-system'
import { setHookSystem, resetHookSystem } from '../../plugins/hooks/hook-system-singleton'

function buildApp(db: any) {
  const app = new Hono()
  app.use('*', async (c, next) => { (c as any).env = { DB: db }; await next() })
  app.route('/api/content', apiContentCrudRoutes)
  return app
}

const json = (method: string, body: any) => ({ method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })

describe('api-content-crud → documents (decommission step)', () => {
  let db: any
  let app: any

  beforeEach(async () => {
    db = createTestD1()
    // Collections are code-only now (id === name) — register in the in-memory registry.
    getCollectionRegistry().register([{ name: 'blog_post', displayName: 'Blog Post', schema: {} }])
    await bootstrapDocumentTypes(db)
    app = buildApp(db)
  })
  afterEach(() => { db.close(); resetCollectionRegistry(); resetHookSystem() })

  it('POST creates a document (not a content row), published, and GET /:id resolves it', async () => {
    const res = await app.request('/api/content', json('POST', { collectionId: 'blog_post', title: 'Hello', slug: 'hello', status: 'published', data: { body: 'x' } }))
    expect(res.status).toBe(201)
    const created = (await res.json()).data
    expect(created.collectionId).toBe('blog_post')

    // stored as a published blog_post document
    const doc = db.raw.prepare("SELECT * FROM documents WHERE type_id='blog_post' AND slug='hello'").get()
    expect(doc).toBeTruthy()
    expect(doc.is_published).toBe(1)
    expect(doc.root_id).toBe(created.id)

    const getRes = await app.request(`/api/content/${created.id}`)
    expect(getRes.status).toBe(200)
    expect((await getRes.json()).data.slug).toBe('hello')
  })

  it('rejects a duplicate slug with 409', async () => {
    await app.request('/api/content', json('POST', { collectionId: 'blog_post', title: 'A', slug: 'dup', data: {} }))
    const res = await app.request('/api/content', json('POST', { collectionId: 'blog_post', title: 'B', slug: 'dup', data: {} }))
    expect(res.status).toBe(409)
  })

  it('PUT saves a new draft and republishes it', async () => {
    const created = (await (await app.request('/api/content', json('POST', { collectionId: 'blog_post', title: 'V1', slug: 'v', status: 'published', data: {} }))).json()).data
    const res = await app.request(`/api/content/${created.id}`, json('PUT', { data: { body: 'v2' }, status: 'published' }))
    expect(res.status).toBe(200)
    // versioning=true on blog_post: publish() keeps the old published row as history.
    // Two rows exist — v1 (old published, now a historical version) and v2 (new current draft + published).
    expect(db.raw.prepare('SELECT COUNT(*) n FROM documents WHERE root_id=?').get(created.id).n).toBe(2)
    expect(db.raw.prepare('SELECT version_number v FROM documents WHERE root_id=? AND is_published=1').get(created.id).v).toBe(2)
  })

  it('DELETE soft-deletes every version row of the root', async () => {
    const created = (await (await app.request('/api/content', json('POST', { collectionId: 'blog_post', title: 'Del', slug: 'del', data: {} }))).json()).data
    const res = await app.request(`/api/content/${created.id}`, { method: 'DELETE' })
    expect(res.status).toBe(200)
    expect(db.raw.prepare('SELECT deleted_at FROM documents WHERE root_id=?').get(created.id).deleted_at).not.toBeNull()
  })

  it('DELETE deindexes the root from documents_fts (raw deleted_at UPDATE bypasses DocumentProjection)', async () => {
    const created = (await (await app.request('/api/content', json('POST', { collectionId: 'blog_post', title: 'Findable', slug: 'findable', status: 'published', data: { body: 'x' } }))).json()).data
    expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id=?').get(created.id).n).toBeGreaterThan(0)

    const res = await app.request(`/api/content/${created.id}`, { method: 'DELETE' })
    expect(res.status).toBe(200)
    expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id=?').get(created.id).n).toBe(0)
  })

  it('POST created published fires content:after:create and content:after:publish (admin parity)', async () => {
    const hooks = new HookSystemImpl()
    setHookSystem(hooks)
    const events: string[] = []
    for (const event of ['content:after:create', 'content:after:publish']) {
      hooks.register(event, async (payload: any) => { events.push(event); return payload })
    }
    const res = await app.request('/api/content', json('POST', { collectionId: 'blog_post', title: 'Pub', slug: 'pub', status: 'published', data: {} }))
    expect(res.status).toBe(201)
    await vi.waitFor(() => expect(events).toEqual(['content:after:create', 'content:after:publish']))

    // A draft create fires no publish event.
    events.length = 0
    const draft = await app.request('/api/content', json('POST', { collectionId: 'blog_post', title: 'Draft', slug: 'drafty', status: 'draft', data: {} }))
    expect(draft.status).toBe(201)
    await vi.waitFor(() => expect(events).toEqual(['content:after:create']))
  })
})

// @ts-nocheck
// Route-level integration tests for content lifecycle hooks on the admin
// routes (admin/API parity): the typed catalog events that fire from
// /api/content must also fire when content is created, edited, duplicated, or
// deleted in the admin UI — before-hooks in-band with persisted mutations and
// CRITICAL cancellation, after-hooks fire-and-forget. Mounts the real
// adminContentRoutes on a Hono app over real SQLite, modeled on
// admin-content-docbacked.integration.test.ts.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { Hono } from 'hono'
import { createTestD1 } from '../utils/d1-sqlite'
import { bootstrapDocumentTypes } from '../../services/document-types-seed'

vi.mock('../../middleware/auth', () => ({
  requireAuth: () => async (_c: any, next: any) => next(),
  requireRole: () => async (_c: any, next: any) => next(),
}))

import adminContentRoutes from '../../routes/admin-content'
import { getCollectionRegistry, resetCollectionRegistry } from '../../services/collection-registry'
import { HookSystemImpl } from '../../plugins/hook-system'
import { setHookSystem, resetHookSystem } from '../../plugins/hooks/hook-system-singleton'

const BLOG_SCHEMA = JSON.stringify({
  type: 'object',
  properties: {
    title: { type: 'string', title: 'Title', required: true },
    slug: { type: 'string', title: 'Slug', required: true },
    content: { type: 'string', title: 'Content', required: true },
    author: { type: 'string', title: 'Author', required: true },
    difficulty: { type: 'string', title: 'Difficulty', enum: ['beginner', 'advanced'], required: true },
    excerpt: { type: 'string', title: 'Excerpt' },
  },
  required: ['title', 'slug', 'content', 'author', 'difficulty'],
})

function buildApp(db: any) {
  const app = new Hono()
  app.use('*', async (c, next) => {
    ;(c as any).env = { DB: db }
    c.set('user', { userId: 'u1', email: 'a@b.c', role: 'admin', exp: 0, iat: 0 })
    c.set('appVersion', 'test')
    await next()
  })
  app.route('/admin/content', adminContentRoutes)
  return app
}

function form(obj: Record<string, string>) {
  const fd = new FormData()
  for (const [k, v] of Object.entries(obj)) fd.append(k, v)
  return fd
}

// after-hooks are fire-and-forget; give the queued dispatch a chance to run.
const flush = () => new Promise((r) => setTimeout(r, 20))

describe('admin-content lifecycle hooks — integration', () => {
  let db: any
  let app: any
  let hooks: HookSystemImpl
  let events: Array<{ event: string; payload: any }>
  const COLL = 'blog_post'

  const record = (event: string) => async (payload: any) => {
    events.push({ event, payload: JSON.parse(JSON.stringify(payload)) })
    return payload
  }
  const fired = (event: string) => events.filter((e) => e.event === event)

  beforeEach(async () => {
    db = createTestD1()
    getCollectionRegistry().register([{ name: 'blog_post', displayName: 'Blog Posts', description: 'Blog', schema: JSON.parse(BLOG_SCHEMA), versioning: true }])
    await bootstrapDocumentTypes(db)
    app = buildApp(db)
    hooks = new HookSystemImpl()
    setHookSystem(hooks)
    events = []
  })
  afterEach(() => { db.close(); resetCollectionRegistry(); resetHookSystem() })

  async function createPost(slug: string, status = 'published') {
    return app.request('/admin/content', {
      method: 'POST',
      body: form({
        collection_id: COLL, title: `Post ${slug}`, slug, content: '<p>body</p>',
        author: 'Ada', difficulty: 'advanced', excerpt: 'x', status,
        action: status === 'published' ? 'save_and_publish' : 'save',
      }),
    })
  }
  const rootOf = (slug: string) => db.raw.prepare('SELECT root_id r FROM documents WHERE slug=?').get(slug)?.r
  const draftData = (rootId: string) =>
    JSON.parse(db.raw.prepare('SELECT data FROM documents WHERE root_id=? AND is_current_draft=1').get(rootId).data)

  it('before:create mutation is persisted; after:create + after:publish fire with collection/id/actor', async () => {
    hooks.register('content:before:create', async (payload: any) => {
      events.push({ event: 'content:before:create', payload: JSON.parse(JSON.stringify(payload)) })
      payload.data.og_image = `/og/${payload.data.slug}.png`
      return payload
    })
    hooks.register('content:after:create', record('content:after:create'))
    hooks.register('content:after:publish', record('content:after:publish'))

    const res = await createPost('hooked')
    expect([200, 302]).toContain(res.status)
    await flush()

    const rootId = rootOf('hooked')
    expect(rootId).toBeTruthy()
    const data = draftData(rootId)
    expect(data.og_image).toBe('/og/hooked.png')
    // Dispatching the hook must not change the stored data shape: the
    // title/slug/status envelope merged into the payload is not persisted
    // beyond the fields the form itself submitted.
    expect(data.status).toBeUndefined()

    const before = fired('content:before:create')
    expect(before).toHaveLength(1)
    expect(before[0].payload.collection).toBe('blog_post')
    expect(before[0].payload.data.title).toBe('Post hooked')
    expect(before[0].payload.data.status).toBe('published')
    expect(before[0].payload.user).toEqual({ id: 'u1', email: 'a@b.c', role: 'admin' })

    const after = fired('content:after:create')
    expect(after).toHaveLength(1)
    expect(after[0].payload).toMatchObject({ collection: 'blog_post', id: rootId })
    expect(after[0].payload.data.og_image).toBe('/og/hooked.png')
    expect(after[0].payload.user.id).toBe('u1')

    // Created published → publish event too.
    expect(fired('content:after:publish')).toHaveLength(1)
    expect(fired('content:after:publish')[0].payload.id).toBe(rootId)
  })

  it('CRITICAL before:create cancels the write and surfaces an error; nothing is written', async () => {
    hooks.register('content:before:create', async () => { throw new Error('CRITICAL: slug is reserved') })

    const res = await createPost('cancelled')
    expect(res.status).toBe(400)
    expect(await res.text()).toContain('cancelled by plugin')
    expect(rootOf('cancelled')).toBeUndefined()
  })

  it('before:update mutation is persisted; after:publish fires only on the publish transition', async () => {
    hooks.register('content:before:update', async (payload: any) => {
      payload.data.og_image = `/og/${payload.data.slug}-v2.png`
      return payload
    })
    hooks.register('content:after:update', record('content:after:update'))
    hooks.register('content:after:publish', record('content:after:publish'))

    await createPost('evolving', 'draft')
    const rootId = rootOf('evolving')
    const update = (status: string) => app.request(`/admin/content/${rootId}`, {
      method: 'PUT',
      body: form({
        _method: 'PUT', collection_id: COLL, title: 'Post evolving', slug: 'evolving',
        content: '<p>v2</p>', author: 'Ada', difficulty: 'beginner', status,
        action: status === 'published' ? 'save_and_publish' : 'save',
      }),
    })

    // draft → published: publish transition fires.
    expect([200, 302]).toContain((await update('published')).status)
    await flush()
    expect(draftData(rootId).og_image).toBe('/og/evolving-v2.png')
    expect(fired('content:after:update')).toHaveLength(1)
    expect(fired('content:after:update')[0].payload).toMatchObject({ collection: 'blog_post', id: rootId })
    expect(fired('content:after:publish')).toHaveLength(1)

    // Already published → saving again is an update, not a new publish.
    expect([200, 302]).toContain((await update('published')).status)
    await flush()
    expect(fired('content:after:update')).toHaveLength(2)
    expect(fired('content:after:publish')).toHaveLength(1)
  })

  it('CRITICAL before:delete cancels; a successful delete fires before/after with the draft data', async () => {
    await createPost('doomed')
    const rootId = rootOf('doomed')

    let cancel = true
    hooks.register('content:before:delete', async (payload: any) => {
      events.push({ event: 'content:before:delete', payload: JSON.parse(JSON.stringify(payload)) })
      if (cancel) throw new Error('CRITICAL: legal hold')
      return payload
    })
    hooks.register('content:after:delete', record('content:after:delete'))

    const blocked = await app.request(`/admin/content/${rootId}/delete`, {
      method: 'POST',
      body: form({ collection: COLL, referrer: '' }),
    })
    expect(blocked.status).toBe(400)
    expect(await blocked.text()).toContain('Delete cancelled by plugin')
    expect(db.raw.prepare('SELECT deleted_at FROM documents WHERE root_id=? AND is_current_draft=1').get(rootId).deleted_at).toBeNull()
    expect(fired('content:after:delete')).toHaveLength(0)

    cancel = false
    const res = await app.request(`/admin/content/${rootId}/delete`, {
      method: 'POST',
      body: form({ collection: COLL, referrer: '' }),
    })
    expect([200, 302]).toContain(res.status)
    await flush()
    expect(db.raw.prepare('SELECT deleted_at FROM documents WHERE root_id=? AND is_current_draft=1').get(rootId).deleted_at).not.toBeNull()

    // Delete payloads carry the current draft's data (cleanup use cases),
    // not the API's empty object.
    const before = fired('content:before:delete')
    expect(before).toHaveLength(2)
    expect(before[1].payload).toMatchObject({ collection: 'blog_post', id: rootId })
    expect(before[1].payload.data.title).toBe('Post doomed')
    expect(before[1].payload.data.author).toBe('Ada')
    const after = fired('content:after:delete')
    expect(after).toHaveLength(1)
    expect(after[0].payload.data.slug).toBe('doomed')
    expect(after[0].payload.user.id).toBe('u1')
  })

  it('duplicate fires before/after:create for the copy and persists the mutation', async () => {
    await createPost('original')
    const rootId = rootOf('original')

    hooks.register('content:before:create', async (payload: any) => {
      payload.data.duplicated = true
      return payload
    })
    hooks.register('content:after:create', record('content:after:create'))

    const res = await app.request('/admin/content/duplicate', {
      method: 'POST',
      body: form({ id: rootId }),
    })
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body.success).toBe(true)
    await flush()

    expect(draftData(body.id).duplicated).toBe(true)
    const after = fired('content:after:create')
    expect(after).toHaveLength(1)
    expect(after[0].payload).toMatchObject({ collection: 'blog_post', id: body.id })
  })

  it('documents sub-routes fire create/update/publish/delete hooks', async () => {
    hooks.register('content:before:create', async (payload: any) => {
      payload.data.derived = 'from-hook'
      return payload
    })
    hooks.register('content:before:update', async (payload: any) => {
      payload.data.derived = 'updated-by-hook'
      return payload
    })
    hooks.register('content:after:create', record('content:after:create'))
    hooks.register('content:after:update', record('content:after:update'))
    hooks.register('content:after:publish', record('content:after:publish'))
    hooks.register('content:before:delete', record('content:before:delete'))
    hooks.register('content:after:delete', record('content:after:delete'))

    // Create via /documents/:typeId/new
    const created = await app.request('/admin/content/documents/blog_post/new', {
      method: 'POST',
      body: form({ title: 'Doc Post', slug: 'doc-post', 'data[author]': 'Ada' }),
    })
    expect([200, 302]).toContain(created.status)
    await flush()
    const rootId = rootOf('doc-post')
    expect(rootId).toBeTruthy()
    expect(draftData(rootId).derived).toBe('from-hook')
    expect(fired('content:after:create')).toHaveLength(1)
    expect(fired('content:after:create')[0].payload).toMatchObject({ collection: 'blog_post', id: rootId })

    // Save draft via /documents/:typeId/:rootId
    const saved = await app.request(`/admin/content/documents/blog_post/${rootId}`, {
      method: 'POST',
      body: form({ _method: 'PUT', title: 'Doc Post', slug: 'doc-post', 'data[author]': 'Ada' }),
    })
    expect([200, 302]).toContain(saved.status)
    await flush()
    expect(draftData(rootId).derived).toBe('updated-by-hook')
    expect(fired('content:after:update')).toHaveLength(1)

    // Publish via /documents/:typeId/:documentId/publish
    const draftId = db.raw.prepare('SELECT id FROM documents WHERE root_id=? AND is_current_draft=1').get(rootId).id
    const published = await app.request(`/admin/content/documents/blog_post/${draftId}/publish`, { method: 'POST' })
    expect([200, 302]).toContain(published.status)
    await flush()
    expect(fired('content:after:publish')).toHaveLength(1)
    expect(fired('content:after:publish')[0].payload.id).toBe(rootId)

    // Delete via /documents/:typeId/:rootId/delete
    const deleted = await app.request(`/admin/content/documents/blog_post/${rootId}/delete`, {
      method: 'POST',
      body: form({ referrer: '' }),
    })
    expect([200, 302]).toContain(deleted.status)
    await flush()
    expect(db.raw.prepare('SELECT deleted_at FROM documents WHERE root_id=? AND is_current_draft=1').get(rootId).deleted_at).not.toBeNull()
    expect(fired('content:before:delete')).toHaveLength(1)
    expect(fired('content:before:delete')[0].payload.data.author).toBe('Ada')
    expect(fired('content:after:delete')).toHaveLength(1)
  })
})

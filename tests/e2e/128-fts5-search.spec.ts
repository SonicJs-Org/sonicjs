import { test, expect, uniqueTestId } from './fixtures'
import { loginAsAdmin } from './utils/test-helpers'

/**
 * FTS5 lexical search (T2.1).
 *
 * Content written through the document model is indexed into `documents_fts` on write (the projection
 * seam), and the ai-search-plugin's `keyword` mode serves bm25-ranked, published-only results via
 * POST /api/search. This spec drives the full HTTP path: create → publish → search, and the
 * deindex paths (draft excluded, unpublish, delete).
 *
 * Prereq: migrations 0009/0010/0011/0012 applied to a disposable local D1 (`E2E_PERSIST_DIR`) — see
 * tests/e2e/README.md:
 *   (cd my-sonicjs-app && npx wrangler d1 migrations apply DB --local --persist-to "$E2E_PERSIST_DIR")
 */

const JSON_HEADERS = { 'Content-Type': 'application/json' }

async function createBlogPost(request: import('@playwright/test').APIRequestContext, marker: string) {
  const res = await request.post('/admin/documents', {
    headers: JSON_HEADERS,
    data: {
      typeId: 'blog_post',
      title: `Searchable ${marker} Post`,
      slug: `searchable-${marker}`,
      data: { title: `Searchable ${marker} Post`, content: `body about ${marker}`, author: 'admin', difficulty: 'beginner' },
    },
  })
  expect(res.ok(), `create failed: ${res.status()} ${await res.text()}`).toBeTruthy()
  const body = await res.json()
  return { rootId: body.data.rootId as string, id: (body.data.id ?? body.data.rootId) as string }
}

async function publish(request: import('@playwright/test').APIRequestContext, id: string) {
  const res = await request.post(`/admin/documents/${id}/publish`, { headers: JSON_HEADERS, data: {} })
  expect(res.ok(), `publish failed: ${res.status()} ${await res.text()}`).toBeTruthy()
}

async function search(request: import('@playwright/test').APIRequestContext, query: string) {
  const res = await request.post('/api/search', { headers: JSON_HEADERS, data: { query, mode: 'keyword' } })
  expect(res.ok(), `search failed: ${res.status()} ${await res.text()}`).toBeTruthy()
  return (await res.json()).data as {
    results: Array<{ id: string; title: string; slug: string; relevance_score?: number; snippet?: string }>
    total: number
    mode: string
  }
}

/**
 * Poll search until the document with `id` appears, or the timeout expires.
 *
 * D1 writes are committed synchronously on the primary but Cloudflare can serve
 * reads from a replica with brief propagation lag. `expect.poll` retries the
 * assertion rather than hard-failing on the first attempt, eliminating flakes
 * caused by read-after-write lag without adding fixed sleeps.
 */
async function expectDocInSearch(
  request: import('@playwright/test').APIRequestContext,
  marker: string,
  id: string,
  message: string,
): Promise<void> {
  await expect.poll(
    async () => {
      const data = await search(request, marker)
      return data.results.some((r) => r.id === id)
    },
    { message, timeout: 6000, intervals: [500, 1000, 2000, 2000] },
  ).toBe(true)
}

/**
 * Poll search to confirm the document with `id` is ABSENT (deindex verification).
 */
async function expectDocNotInSearch(
  request: import('@playwright/test').APIRequestContext,
  marker: string,
  id: string,
  message: string,
): Promise<void> {
  await expect.poll(
    async () => {
      const data = await search(request, marker)
      return !data.results.some((r) => r.id === id)
    },
    { message, timeout: 6000, intervals: [500, 1000, 2000, 2000] },
  ).toBe(true)
}

test.describe('FTS5 lexical search @api', () => {
  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page)
  })

  test('published content is searchable by title via /api/search keyword mode', async ({ page }) => {
    const marker = `quokka${Date.now()}`
    const { id } = await createBlogPost(page.request, marker)
    await publish(page.request, id)

    await expectDocInSearch(page.request, marker, id, 'published doc should appear in keyword search')
    // Fetch the hit for field-level assertions after we know it's present.
    const data = await search(page.request, marker)
    const hit = data.results.find((r) => r.id === id)!
    expect(data.mode).toBe('keyword')
    expect(hit.title).toContain('<mark>') // FTS highlight wraps the matched term
    expect(typeof hit.relevance_score).toBe('number')
  })

  test('post body text is searchable with a highlighted snippet (fulltext content field)', async ({ page }) => {
    // Marker appears ONLY in data.content — title/slug stay generic so a hit proves body indexing.
    // (FTS MATCH spans all columns, so a marker in the slug would false-positive this test.)
    const marker = `capybara${Date.now()}`
    const res = await page.request.post('/admin/documents', {
      headers: JSON_HEADERS,
      data: {
        typeId: 'blog_post',
        title: 'Plain Title Only',
        slug: `plain-${Date.now()}`,
        data: {
          title: 'Plain Title Only',
          content: `<h2>Field Notes</h2><p>A deep dive about ${marker} habitats along the river.</p>`,
          author: 'admin',
          difficulty: 'beginner',
        },
      },
    })
    expect(res.ok(), `create failed: ${res.status()} ${await res.text()}`).toBeTruthy()
    const created = await res.json()
    const id = (created.data.id ?? created.data.rootId) as string
    await publish(page.request, id)

    await expectDocInSearch(page.request, marker, id, 'doc should be found by body-only text')
    const data = await search(page.request, marker)
    const hit = data.results.find((r) => r.id === id)!
    expect(hit.snippet ?? '').toContain('<mark>') // snippet() highlights the body match
    expect(hit.snippet ?? '').not.toContain('<h2>') // HTML stripped before indexing
  })

  test('a draft (unpublished) is NOT returned by public search', async ({ page }) => {
    const marker = `wombat${Date.now()}`
    await createBlogPost(page.request, marker) // left as a draft
    const data = await search(page.request, marker)
    expect(data.results.some((r) => r.title?.toLowerCase().includes(marker))).toBeFalsy()
  })

  test('unpublish removes a doc from public search', async ({ page }) => {
    const marker = `badger${Date.now()}`
    const { id } = await createBlogPost(page.request, marker)
    await publish(page.request, id)
    await expectDocInSearch(page.request, marker, id, 'doc should appear before unpublish')

    const res = await page.request.post(`/admin/documents/${id}/unpublish`, { headers: JSON_HEADERS, data: {} })
    expect(res.ok(), `unpublish failed: ${res.status()}`).toBeTruthy()
    await expectDocNotInSearch(page.request, marker, id, 'unpublished doc should be removed from search')
  })

  test('updating and republishing removes old content and leaves exactly one result', async ({ page }) => {
    let rootId: string | null = null
    try {
      // FTS5 treats hyphens as token boundaries; strip them so each UUID marker stays one term.
      const oldMarker = uniqueTestId('narwhal').replace(/-/g, '')
      const newMarker = uniqueTestId('puffin').replace(/-/g, '')
      const created = await createBlogPost(page.request, oldMarker)
      rootId = created.rootId
      const oldId = created.id
      await publish(page.request, oldId)
      await expectDocInSearch(page.request, oldMarker, oldId, 'old published content should appear before update')

      const update = await page.request.put(`/admin/documents/${rootId}`, {
        headers: JSON_HEADERS,
        data: {
          title: `Searchable ${newMarker} Post`,
          slug: `searchable-${newMarker}`,
          data: {
            title: `Searchable ${newMarker} Post`,
            content: `body about ${newMarker}`,
            author: 'admin',
            difficulty: 'beginner',
          },
        },
      })
      expect(update.ok(), `update failed: ${update.status()} ${await update.text()}`).toBeTruthy()
      const newId = (await update.json()).data.id as string
      expect(newId).not.toBe(oldId)

      await publish(page.request, newId)
      await expectDocInSearch(page.request, newMarker, newId, 'republished content should be searchable')
      await expect.poll(
        async () => (await search(page.request, oldMarker)).results.length,
        { message: 'old content must not remain searchable after republish', timeout: 6000, intervals: [500, 1000, 2000] },
      ).toBe(0)
      const newData = await search(page.request, newMarker)
      expect(newData.results.map((r) => r.id)).toEqual([newId])
      expect(newData.total).toBe(1)
    } finally {
      if (rootId) {
        const cleanup = await page.request.delete(`/admin/content/${rootId}`)
        expect(cleanup.ok(), `cleanup failed: ${cleanup.status()} ${await cleanup.text()}`).toBeTruthy()
      }
    }
  })

  test('delete removes a doc from public search', async ({ page }) => {
    const marker = `otter${Date.now()}`
    const { id } = await createBlogPost(page.request, marker)
    await publish(page.request, id)
    await expectDocInSearch(page.request, marker, id, 'doc should appear before delete')

    const res = await page.request.delete(`/admin/documents/${id}`)
    expect(res.ok(), `delete failed: ${res.status()}`).toBeTruthy()
    await expectDocNotInSearch(page.request, marker, id, 'deleted doc should be removed from search')
  })

  // ── SECURITY regressions (fresh-review findings) ─────────────────────────────────────────────

  test('a draft is NOT exposed even when the client sends filters.status:[draft] @smoke', async ({ page }) => {
    // The exploit: an unauthenticated caller trying to relax the published gate via request filters.
    const marker = `civet${Date.now()}`
    await createBlogPost(page.request, marker) // left as a draft
    const res = await page.request.post('/api/search', {
      headers: JSON_HEADERS,
      data: { query: marker, mode: 'keyword', filters: { status: ['draft'] } },
    })
    expect(res.ok(), `search failed: ${res.status()}`).toBeTruthy()
    const data = (await res.json()).data
    expect(data.results.some((r: { title?: string }) => r.title?.toLowerCase().includes(marker))).toBeFalsy()
  })

  test('deleting via /admin/content also removes a doc from public search', async ({ page }) => {
    // The primary content-delete UI does a raw deleted_at UPDATE; it must still deindex FTS.
    const marker = `stoat${Date.now()}`
    const { rootId } = await createBlogPost(page.request, marker)
    await publish(page.request, rootId)
    await expectDocInSearch(page.request, marker, rootId, 'doc should appear before admin-content delete')

    const res = await page.request.delete(`/admin/content/${rootId}`)
    expect(res.ok(), `admin-content delete failed: ${res.status()}`).toBeTruthy()
    await expectDocNotInSearch(page.request, marker, rootId, 'admin-content deleted doc should be deindexed')
  })

  test('deleting via /api/:collection/:id also removes a doc from public search', async ({ page }) => {
    // Same raw deleted_at UPDATE bypass as the admin-content route, in a separate handler.
    const marker = `heron${Date.now()}`
    const { rootId } = await createBlogPost(page.request, marker)
    await publish(page.request, rootId)
    await expectDocInSearch(page.request, marker, rootId, 'doc should appear before api collection delete')

    const res = await page.request.delete(`/api/blog-posts/${rootId}`)
    expect(res.ok(), `api delete failed: ${res.status()}`).toBeTruthy()
    await expectDocNotInSearch(page.request, marker, rootId, 'api-deleted doc should be deindexed')
  })

  test('deleting via /api/content/:id also removes a doc from public search', async ({ page }) => {
    // Same raw deleted_at UPDATE bypass, again in a third, separate handler.
    const marker = `otter${Date.now()}`
    const { rootId } = await createBlogPost(page.request, marker)
    await publish(page.request, rootId)
    await expectDocInSearch(page.request, marker, rootId, 'doc should appear before api/content delete')

    const res = await page.request.delete(`/api/content/${rootId}`)
    expect(res.ok(), `api-content-crud delete failed: ${res.status()}`).toBeTruthy()
    await expectDocNotInSearch(page.request, marker, rootId, 'api/content deleted doc should be deindexed')
  })

  test('HTML in a published title is escaped in search results — only <mark> survives (R8)', async ({ page }) => {
    const marker = `lynx${Date.now()}`
    const create = await page.request.post('/admin/documents', {
      headers: JSON_HEADERS,
      data: {
        typeId: 'blog_post',
        title: `${marker} <img src=x onerror=alert(1)>`,
        slug: `xss-${Date.now()}`,
        data: { title: `${marker} <img src=x onerror=alert(1)>`, content: 'plain body', author: 'admin', difficulty: 'beginner' },
      },
    })
    expect(create.ok(), `create failed: ${create.status()} ${await create.text()}`).toBeTruthy()
    const created = await create.json()
    const id = (created.data.id ?? created.data.rootId) as string
    await publish(page.request, id)

    await expectDocInSearch(page.request, marker, id, 'XSS doc should be found')
    const hit = (await search(page.request, marker)).results.find((r) => r.id === id)!
    expect(hit.title).not.toContain('<img') // injected tag never reaches the client raw
    expect(hit.title).toContain('&lt;img') // it is escaped
    expect(hit.title).toContain('<mark>') // the highlight markup we control does survive
  })
})

import { test, expect } from './fixtures'
import type { APIRequestContext, Page } from './fixtures'
import { loginAsAdmin, isFeatureAvailable, TEST_ORIGIN } from './utils/test-helpers'
import { ensurePluginActive } from './fixtures/plugin-fixtures'

// Writes clear list caches by collection name (faq); both lists are read by slug (faqs), one
// with a query long enough to hash its cache key.
test.describe('API list cache is cleared by writes @plugins @api', () => {
  let featureAvailable = false
  const created: string[] = []

  test.beforeAll(async ({ request }) => {
    featureAvailable = await isFeatureAvailable(request, '/admin/cache')
  })
  test.beforeEach(() => { test.skip(!featureAvailable, 'Plugin/feature not available in this deployment') })

  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page, false)
    await ensurePluginActive(page, 'core-cache')
  })

  test.afterEach(async ({ page }) => {
    for (const id of created.splice(0)) await page.request.delete(`/api/content/${id}`)
  })

  async function read(anon: APIRequestContext, url: string) {
    const res = await anon.get(url)
    expect(res.status()).toBe(200)
    return { cache: res.headers()['x-cache-status'], body: await res.json() }
  }

  // Sent on the anonymous connection, with the admin session cookie on this request only.
  async function createFaq(anon: APIRequestContext, page: Page, question: string) {
    const cookie = (await page.context().cookies(TEST_ORIGIN)).map(c => `${c.name}=${c.value}`).join('; ')
    const res = await anon.post('/api/content', {
      headers: { cookie },
      data: {
        collectionId: 'faq',
        title: question,
        slug: question.toLowerCase().replace(/[^a-z0-9]+/g, '-'),
        status: 'published',
        data: { question, answer: 'Cache invalidation check' },
      },
    })
    expect(res.status()).toBe(201)
    created.push((await res.json()).data.id)
  }

  const listed = (body: any, title: string) => body.data.some((d: any) => d.title === title)

  for (const [label, url] of [
    ['read by slug', '/api/faqs?limit=100'],
    [
      'read with a long query',
      `/api/collections/faqs/content?limit=100&where[title][not_equals]=${'z'.repeat(300)}&sort=${encodeURIComponent('[{"field":"title","order":"desc"}]')}`,
    ],
  ] as const) {
    test(`a new published item appears in a cached list ${label}`, async ({ page, browser }) => {
      // Reads and the write share one connection so they usually reach the same isolate: a write
      // can't clear another isolate's memory copy, so poll as the 97 cache-invalidation spec does.
      const ctx = await browser.newContext({ baseURL: TEST_ORIGIN })
      const anon = ctx.request
      try {
        await expect.poll(async () => (await read(anon, url)).cache, { timeout: 15000 }).toBe('HIT')

        const question = `List cache ${label} ${Date.now()}`
        await createFaq(anon, page, question)

        await expect.poll(async () => listed((await read(anon, url)).body, question), { timeout: 20000 }).toBe(true)
      } finally {
        await ctx.close()
      }
    })
  }
})

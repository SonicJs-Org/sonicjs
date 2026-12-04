import { test, expect } from './fixtures'
import type { Browser, Page } from './fixtures'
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

  async function anonList(browser: Browser, url: string) {
    const ctx = await browser.newContext({ baseURL: TEST_ORIGIN })
    const res = await ctx.request.get(url)
    expect(res.status()).toBe(200)
    const out = { cache: res.headers()['x-cache-status'], body: await res.json() }
    await ctx.close()
    return out
  }

  async function createFaq(page: Page, question: string) {
    const res = await page.request.post('/api/content', {
      data: {
        collectionId: 'faq',
        title: question,
        slug: question.toLowerCase().replace(/[^a-z0-9]+/g, '-'),
        status: 'published',
        data: { question, answer: 'Cache invalidation check' },
      },
    })
    expect(res.status()).toBe(201)
    const body = await res.json()
    created.push(body.data.id)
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
      await anonList(browser, url)
      expect((await anonList(browser, url)).cache).toBe('HIT')

      const question = `List cache ${label} ${Date.now()}`
      await createFaq(page, question)

      const after = await anonList(browser, url)
      expect(after.cache).toBe('MISS')
      expect(listed(after.body, question)).toBe(true)
    })
  }
})

import { test, expect } from './fixtures'
import type { Browser } from './fixtures'
import { loginAsAdmin, isFeatureAvailable, TEST_ORIGIN } from './utils/test-helpers'
import { ensurePluginActive } from './fixtures/plugin-fixtures'

async function anonGet(browser: Browser, url: string) {
  const ctx = await browser.newContext({ baseURL: TEST_ORIGIN })
  expect((await ctx.request.get(url)).status()).toBe(200)
  await ctx.close()
}

// The URL catalog groups list requests by collection name (faq), also when the URL used the slug (faqs).
test.describe('Admin Cache → URL catalog collection and clear @plugins @api', () => {
  let featureAvailable = false
  test.beforeAll(async ({ request }) => {
    featureAvailable = await isFeatureAvailable(request, '/admin/cache')
  })
  test.beforeEach(() => { test.skip(!featureAvailable, 'Plugin/feature not available in this deployment') })

  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page, false)
    await ensurePluginActive(page, 'core-cache')
  })

  test('a list read by slug is catalogued under the collection name', async ({ page, browser }) => {
    const token = `catalog-${Date.now()}`
    await anonGet(browser, `/api/faqs?limit=7&where[title][not_equals]=${token}`)

    await expect.poll(async () => {
      const { data } = await (await page.request.get('/admin/cache/catalog?limit=1000')).json()
      return data.entries.find((e: any) => e.path === '/api/faqs' && e.queryString.includes(token))?.collection
    }, { timeout: 15000 }).toBe('faq')
  })

  test('clearing reports how many saved entries were removed and whether any remain', async ({ page }) => {
    // A large catalog takes more than one request; each says whether entries remain.
    let body: any
    for (let i = 0; i < 20; i++) {
      const res = await page.request.post('/admin/cache/catalog/clear')
      expect(res.ok()).toBeTruthy()
      body = await res.json()
      expect(body.success).toBe(true)
      expect(typeof body.cleared).toBe('number')
      if (!body.remaining) break
      expect(body.message).toContain('partly cleared')
    }
    expect(body.remaining).toBe(false)
    expect(body.message).toBe('URL catalog cleared')
  })

  test('the Clear button shows the message from the server', async ({ page, browser }) => {
    const clear = page.locator('button[onclick="clearUrlCatalog()"]')
    // The button only renders once the catalog has an entry.
    await expect(async () => {
      await anonGet(browser, '/api/faqs?limit=3')
      await page.goto('/admin/cache#url-catalog', { waitUntil: 'domcontentloaded' })
      await expect(clear).toBeAttached({ timeout: 2000 })
    }).toPass({ timeout: 30000 })
    await page.waitForSelector('#tab-panel-url-catalog:not(.hidden)', { timeout: 10000 }).catch(() => page.locator('#tab-url-catalog').click())

    const response = page.waitForResponse(r => r.url().includes('/admin/cache/catalog/clear'))
    const dialog = page.waitForEvent('dialog')
    await clear.click()
    // The alert blocks the page, so accept it before reading the response body.
    const d = await dialog
    const shown = d.message()
    await d.accept()
    const { message } = await (await response).json()
    expect(message).toMatch(/^URL catalog (cleared|partly cleared)/)
    expect(shown).toBe(message)
  })
})

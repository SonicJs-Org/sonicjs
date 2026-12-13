import { test, expect } from './fixtures'
import { loginAsAdmin } from './utils/test-helpers'

test.describe('Blocks field validation @content', () => {
  test('rejects array entries when validating a blocks field', async ({ page, request }) => {
    await loginAsAdmin(page)

    const cookies = await page.context().cookies()
    const cookieHeader = cookies.map(cookie => `${cookie.name}=${cookie.value}`).join('; ')

    const response = await request.post('/admin/content', {
      multipart: {
        collection_id: 'e2e_test',
        title: 'Blocks validation regression',
        slug: 'blocks-validation-regression',
        status: 'draft',
        body: JSON.stringify([['hero', 'not a block object']]),
      },
      headers: {
        Cookie: cookieHeader,
        'HX-Request': 'true',
      },
    })

    expect(response.ok()).toBeTruthy()
    const html = await response.text()
    expect(html).toContain('Please fix the validation errors below.')
    expect(html).toContain('body: Block #1 must be an object')
  })
})

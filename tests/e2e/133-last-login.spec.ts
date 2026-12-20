import { test, expect } from './fixtures'
import { getCsrfTokenFromPage, loginAsAdmin, submitLoginForm } from './utils/test-helpers'

test.describe('Last login @auth', () => {
  test('the Users page shows "Never" until a user signs in, then the date', async ({ page, browser }) => {
    const unique = `${Date.now()}${Math.floor(Math.random() * 1e4)}`
    const email = `last-login-${unique}@example.com`
    const password = `LastLogin${unique}!`

    await loginAsAdmin(page, '/admin/users')
    const headers = { 'X-CSRF-Token': await getCsrfTokenFromPage(page) }
    const created = await page.request.post('/admin/users/new', {
      headers,
      form: {
        email,
        first_name: 'Last',
        last_name: 'Login',
        password,
        confirm_password: password,
        role: 'role-editor',
        is_active: '1',
        email_verified: '1',
      },
    })
    // Validation errors come back as a 200 with an alert.
    expect(created.status()).toBeLessThan(400)
    expect(await created.text()).not.toContain('bg-error/10')

    const row = page.locator('tbody tr', { hasText: email })
    const showUser = () => page.goto(`/admin/users?search=${encodeURIComponent(email)}`)
    const rowUserId = async () =>
      (await row.getAttribute('onclick', { timeout: 5000 }).catch(() => null))?.match(/\/admin\/users\/([^/']+)\/edit/)?.[1]
    const signInAs = async (pass: string, landing: RegExp) => {
      const visitor = await browser.newContext()
      try {
        const loginPage = await visitor.newPage()
        await loginPage.goto('/auth/login')
        await submitLoginForm(loginPage, email, pass, landing)
      } finally {
        await visitor.close()
      }
    }

    let userId: string | undefined
    try {
      await showUser()
      userId = await rowUserId()
      expect(userId).toBeTruthy()
      await expect(row).toContainText('Never')

      await signInAs(`${password}-wrong`, /[?&]error=|\/auth\/login/)
      await showUser()
      await expect(row).toContainText('Never')

      // Where the user lands depends on their role; only the sign-in matters here.
      await signInAs(password, /\/admin|[?&]error=/)
      await showUser()
      await expect(row).toBeVisible()
      await expect(row).not.toContainText('Never')

      await page.goto(`/admin/users/${userId}/edit`)
      await expect(page.locator('dt', { hasText: 'Last Login' })).toBeVisible()
    } finally {
      if (!userId) {
        await showUser().catch(() => {})
        userId = await rowUserId()
      }
      if (userId) {
        const removed = await page.request.delete(`/admin/users/${userId}`, { headers, data: { hardDelete: true } })
        expect.soft(removed.status()).toBe(200)
      }
    }
  })
})

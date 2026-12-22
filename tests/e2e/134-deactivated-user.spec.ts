import { test, expect } from './fixtures'
import { prepareLocalRequest } from './utils/local-client'
import { getCsrfTokenFromPage, loginAsAdmin, TEST_ORIGIN } from './utils/test-helpers'

test.describe('Deactivated users @auth', () => {
  test('deactivating a user ends their session and refuses a new sign-in', async ({ page, playwright, resourceId }, testInfo) => {
    const email = `deactivated-${resourceId}@example.com`
    const password = 'Deactivated-Pass-1!'

    await loginAsAdmin(page, '/admin/users')
    const headers = { 'X-CSRF-Token': await getCsrfTokenFromPage(page) }
    const created = await page.request.post('/admin/users/new', {
      headers,
      form: {
        email,
        first_name: 'De',
        last_name: 'Activated',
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
    const findUserId = async () => {
      // Not the whole email: D1 refuses a LIKE pattern over 50 bytes.
      await page.goto(`/admin/users?search=${resourceId.slice(-12)}`)
      return (await row.getAttribute('onclick'))?.match(/\/admin\/users\/([^/']+)\/edit/)?.[1]
    }
    const visitor = prepareLocalRequest(
      await playwright.request.newContext({ baseURL: TEST_ORIGIN, extraHTTPHeaders: { Origin: TEST_ORIGIN } }),
      TEST_ORIGIN,
      testInfo.file,
    )
    let userId: string | undefined

    try {
      userId = await findUserId()
      expect(userId).toBeTruthy()
      const signIn = () => visitor.post('/auth/sign-in/email', { data: { email, password } })
      const me = async () => (await visitor.get('/auth/me')).status()
      const setActive = (active: boolean) => page.request.post(`/admin/users/${userId}/toggle`, { headers, data: { active } })

      const signedIn = await signIn()
      expect(signedIn.status(), await signedIn.text()).toBe(200)
      expect(await me()).toBe(200)

      const toggled = await setActive(false)
      expect(toggled.status(), await toggled.text()).toBe(200)
      expect(await me()).toBe(401)
      expect((await signIn()).status()).toBe(403)

      expect((await setActive(true)).status()).toBe(200)
      expect(await me()).toBe(401)
      expect((await signIn()).status()).toBe(200)
      expect(await me()).toBe(200)
    } finally {
      await visitor.dispose()
      userId ??= await findUserId()
      const removed = await page.request.delete(`/admin/users/${userId}`, { headers, data: { hardDelete: true } })
      expect.soft(removed.status()).toBe(200)
    }
  })
})

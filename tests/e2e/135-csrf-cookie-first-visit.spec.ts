import { test, expect } from './fixtures'
import { IS_REMOTE_DEPLOYMENT, TEST_ORIGIN, d1Query } from './utils/test-helpers'

// The csrf_token cookie is written after the page's own response, so a first visit must still get
// exactly one, and it must not push out cookies the page sets itself.
test.describe('CSRF cookie on a first visit @auth', () => {
  const csrfCookies = (headers: { name: string; value: string }[]) =>
    headers.filter((h) => h.name.toLowerCase() === 'set-cookie' && h.value.startsWith('csrf_token='))

  test('a first visit gets one token and later visits keep it', async ({ request }) => {
    const first = await request.get('/auth/login')
    expect(first.status()).toBe(200)
    expect(csrfCookies(first.headersArray())).toHaveLength(1)

    const second = await request.get('/auth/login')
    expect(second.status()).toBe(200)
    expect(csrfCookies(second.headersArray())).toHaveLength(0)
  })

  test('sign-out clears the token instead of issuing a new one', async ({ request }) => {
    const response = await request.get('/auth/logout', { maxRedirects: 0 })
    expect(response.status()).toBe(302)
    const cookies = csrfCookies(response.headersArray())
    expect(cookies).toHaveLength(1)
    expect(cookies[0]!.value).toMatch(/max-age=0/i)
  })
})

// A browser opening a magic link usually has no csrf_token yet: another device, a mail app, or a
// first visit. The session cookie from the verify redirect must survive the new csrf_token.
test.describe('Magic link in a fresh browser @auth @lock-auth-registration', () => {
  // The link is read from the local database, which a remote preview does not expose.
  const featureAvailable = !IS_REMOTE_DEPLOYMENT
  const headers = { 'Content-Type': 'application/json', Origin: TEST_ORIGIN }

  test('signs the user in', async ({ request, browser, resourceId }) => {
    test.skip(!featureAvailable, 'Needs the local database to read the magic link')
    const email = `magic-fresh-${resourceId}@example.com`
    const signUp = await request.post('/auth/sign-up/email', {
      headers,
      data: { email, password: 'correct-horse-battery-staple', name: 'Magic Fresh' },
    })
    expect(signUp.status()).toBe(200)
    const send = await request.post('/auth/sign-in/magic-link', { headers, data: { email, callbackURL: '/admin' } })
    expect(send.status()).toBe(200)
    const [row] = d1Query<{ identifier: string }>(
      // Other rows (password resets) hold plain text, which json_extract rejects.
      `SELECT identifier FROM auth_verification WHERE CASE WHEN json_valid(value) THEN json_extract(value, '$.email') END = '${email}' ORDER BY created_at DESC LIMIT 1`,
    )
    if (!row) throw new Error(`No magic link verification row for ${email}`)
    const token = row.identifier.replace(/^magic-link:/, '')

    const fresh = await browser.newContext()
    try {
      const verify = await fresh.request.get(`/auth/magic-link/verify?token=${token}&callbackURL=%2Fadmin`, { maxRedirects: 0 })
      expect(verify.status()).toBe(302)
      expect(verify.headers()['location']).not.toContain('error=')
      const session = await (await fresh.request.get('/auth/get-session')).json()
      expect(session?.user?.email).toBe(email)
    } finally {
      await fresh.close()
    }
  })
})

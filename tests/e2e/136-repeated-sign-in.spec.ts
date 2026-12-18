import { test, expect, type APIRequestContext } from './fixtures'
import { TEST_ORIGIN } from './utils/test-helpers'

// Each sign-in rewrites one KV key for the user, and KV takes about one write per second per key.
// Local KV has no such limit, so this only bites against a deployed preview.
test.describe('Repeated sign-in @auth @lock-auth-registration', () => {
  test('one user can sign in several times in a row', async ({ playwright, request, resourceId }) => {
    const credentials = { email: `repeat-${resourceId}@example.com`, password: `Repeat-${resourceId}!` }
    const headers = { Origin: TEST_ORIGIN }

    const signUp = await request.post('/auth/sign-up/email', { data: { ...credentials, name: 'Repeat User' }, headers })
    expect(signUp.status()).toBe(200)

    // One context per sign-in, so each keeps its own session cookie.
    const sessions: APIRequestContext[] = []
    for (let i = 0; i < 10; i++) {
      const ctx = await playwright.request.newContext({ baseURL: TEST_ORIGIN })
      expect((await ctx.post('/auth/sign-in/email', { data: credentials, headers })).status()).toBe(200)
      sessions.push(ctx)
    }

    // Every session must work. The list count is not checked: KV can serve a stale list.
    for (const ctx of sessions) {
      expect((await (await ctx.get('/auth/get-session')).json())?.user?.email).toBe(credentials.email)
    }
    await Promise.all(sessions.map((ctx) => ctx.dispose()))
  })
})

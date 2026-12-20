import { test, expect, type APIRequestContext } from './fixtures'
import { TEST_ORIGIN } from './utils/test-helpers'

// Each sign-in rewrites one KV key for the user, and KV takes about one write per second per key.
// Local KV has no such limit, so this only bites against a deployed preview.
test.describe('Repeated sign-in @auth @lock-auth-registration', () => {
  test('one user can sign in several times at once', async ({ playwright, request, resourceId }) => {
    const credentials = { email: `repeat-${resourceId}@example.com`, password: `Repeat-${resourceId}!` }
    const headers = { Origin: TEST_ORIGIN }
    const email = async (ctx: APIRequestContext) => {
      const res = await ctx.get('/auth/get-session')
      expect(res.status()).toBe(200)
      return (await res.json())?.user?.email
    }

    const signUp = await request.post('/auth/sign-up/email', { data: { ...credentials, name: 'Repeat User' }, headers })
    expect(signUp.status()).toBe(200)

    // One context per sign-in, so each keeps its own session cookie.
    const sessions: APIRequestContext[] = []
    try {
      // Three at a time, so their session list writes collide.
      for (let batch = 0; batch < 2; batch++) {
        const batchSessions = await Promise.all([0, 1, 2].map(() => playwright.request.newContext({ baseURL: TEST_ORIGIN })))
        sessions.push(...batchSessions)
        const statuses = await Promise.all(
          batchSessions.map(async (ctx) => (await ctx.post('/auth/sign-in/email', { data: credentials, headers })).status()),
        )
        expect(statuses).toEqual([200, 200, 200])
      }

      // Every session must work. The list is not checked: KV keeps the last of two writes that
      // land together, so concurrent sign-ins can drop each other from it.
      for (const ctx of sessions) expect(await email(ctx)).toBe(credentials.email)
    } finally {
      await Promise.all(sessions.map((ctx) => ctx.dispose()))
    }
  })
})

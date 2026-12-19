import { test, expect, type APIRequestContext } from './fixtures'
import { TEST_ORIGIN } from './utils/test-helpers'

// Each sign-in and sign-out rewrites one KV key for the user, and KV takes about one write per
// second per key. Local KV has no such limit, so this only bites against a deployed preview.
test.describe('Repeated sign-in @auth @lock-auth-registration', () => {
  test('one user can sign in several times at once, then sign the other sessions out', async ({ playwright, request, resourceId }) => {
    const credentials = { email: `repeat-${resourceId}@example.com`, password: `Repeat-${resourceId}!` }
    const headers = { Origin: TEST_ORIGIN }
    const email = async (ctx: APIRequestContext) => (await (await ctx.get('/auth/get-session')).json())?.user?.email ?? null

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

      // Every session must work. The list count is not checked: KV can serve a stale list.
      for (const ctx of sessions) expect(await email(ctx)).toBe(credentials.email)

      // Better Auth removes each other session from the list at once.
      expect((await sessions[0].post('/auth/revoke-other-sessions', { data: {}, headers })).status()).toBe(200)
      expect(await email(sessions[0])).toBe(credentials.email)
      for (const ctx of sessions.slice(1)) expect(await email(ctx)).toBeNull()
    } finally {
      await Promise.all(sessions.map((ctx) => ctx.dispose()))
    }
  })
})

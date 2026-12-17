import { test, expect } from './fixtures'
import { TEST_ORIGIN } from './utils/test-helpers'

// Each sign-in rewrites one KV key for the user, and KV takes about one write per second per key.
// Local KV has no such limit, so this only bites against a deployed preview.
test.describe('Repeated sign-in @auth @lock-auth-registration', () => {
  test('one user can sign in several times in a row', async ({ request }) => {
    const unique = Date.now()
    const credentials = { email: `repeat-${unique}@example.com`, password: `Repeat${unique}!` }
    const headers = { Origin: TEST_ORIGIN }

    const signUp = await request.post('/auth/sign-up/email', { data: { ...credentials, name: 'Repeat User' }, headers })
    expect(signUp.status()).toBe(200)

    const statuses: number[] = []
    for (let i = 0; i < 10; i++) {
      statuses.push((await request.post('/auth/sign-in/email', { data: credentials, headers })).status())
    }
    expect(statuses).toEqual(Array(10).fill(200))
  })
})

/**
 * Two sign-ins for one user that read the KV session list at the same moment. KV takes one write
 * per second per key, so the second list write gets a 429. Retrying it must not drop the first
 * sign-in from the list, or "revoke other sessions" would leave that session running.
 * Real Better Auth over real (better-sqlite3) D1; KV is a Map that enforces the write limit.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { createAuth } from '../../auth/config'
import { createTestD1, type TestD1 } from '../utils/d1-sqlite'
import { totpFromOtpauthUri } from '../utils/totp'
import type { Bindings } from '../../app'

const ORIGIN = 'https://sonic.test'
const PASSWORD = 'correct-horse-battery-staple'

let db: TestD1
let kv: Map<string, string>
let lastWrite: Map<string, number>
// When set, the first read of the session list waits for the second, as two isolates would.
let listReadBarrier: { waiting: (() => void)[]; count: number } | null

const limited = (key: string) => {
  const now = Date.now()
  if (now - (lastWrite.get(key) ?? 0) < 1000) throw new Error('KV PUT failed: 429 Too Many Requests')
  lastWrite.set(key, now)
}

const env = () =>
  ({
    DB: db,
    CACHE_KV: {
      get: async (k: string) => {
        if (listReadBarrier && k.startsWith('active-sessions-') && listReadBarrier.count < 2) {
          const barrier = listReadBarrier
          barrier.count++
          if (barrier.count < 2) await new Promise<void>((resolve) => barrier.waiting.push(resolve))
          else barrier.waiting.splice(0).forEach((resolve) => resolve())
        }
        return kv.get(k) ?? null
      },
      put: async (k: string, v: string) => {
        limited(k)
        kv.set(k, v)
      },
      delete: async (k: string) => {
        limited(k)
        kv.delete(k)
      },
    },
    BETTER_AUTH_SECRET: 'test-better-auth-secret-at-least-32-chars',
    BETTER_AUTH_URL: ORIGIN,
    JWT_SECRET: 'test-jwt-secret-value-32-chars-long!!',
  }) as unknown as Bindings

async function call(method: 'GET' | 'POST', path: string, body?: unknown, cookie?: string) {
  const headers: Record<string, string> = { Origin: ORIGIN, 'cf-connecting-ip': '203.0.113.9' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (cookie) headers.Cookie = cookie
  const res = await createAuth(env(), undefined, ORIGIN).handler(
    new Request(`${ORIGIN}/auth${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) }),
  )
  const session = res.headers.getSetCookie().find((c) => c.includes('session_token='))
  return { status: res.status, cookie: session?.split(';')[0], json: async () => res.json() }
}

const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

beforeEach(() => {
  db = createTestD1()
  kv = new Map()
  lastWrite = new Map()
  listReadBarrier = null
})

afterEach(() => db.close())

describe('session list under the KV write limit', { timeout: 60_000 }, () => {
  it('keeps both of two simultaneous sign-ins in the list', async () => {
    const email = 'twice@sonic.test'
    expect((await call('POST', '/sign-up/email', { email, password: PASSWORD, name: 'T' })).status).toBe(200)
    await pause(1100)

    listReadBarrier = { waiting: [], count: 0 }
    const [a, b] = await Promise.all([
      call('POST', '/sign-in/email', { email, password: PASSWORD }),
      call('POST', '/sign-in/email', { email, password: PASSWORD }),
    ])
    expect([a.status, b.status]).toEqual([200, 200])

    const sessions = (await (await call('GET', '/list-sessions', undefined, a.cookie)).json()) as unknown[]
    expect(sessions).toHaveLength(3)
  })

  it('leaves no session in the list that a two-factor sign-in created and deleted', async () => {
    const email = 'second-factor@sonic.test'
    const signedUp = await call('POST', '/sign-up/email', { email, password: PASSWORD, name: 'T' })
    await pause(1100)
    const { totpURI } = await (await call('POST', '/two-factor/enable', { password: PASSWORD }, signedUp.cookie)).json()
    const confirmed = await call('POST', '/two-factor/verify-totp', { code: await totpFromOtpauthUri(totpURI) }, signedUp.cookie)
    expect(confirmed.status).toBe(200)
    await pause(1100)

    // Better Auth adds a session to the list, then deletes it until the code is given.
    const challenge = await call('POST', '/sign-in/email', { email, password: PASSWORD })
    expect(await challenge.json()).toMatchObject({ twoFactorRedirect: true })
    const userId = (db.raw.prepare('SELECT id FROM auth_user WHERE email = ?').get(email) as { id: string }).id
    const list = JSON.parse(kv.get(`active-sessions-${userId}`) ?? '[]') as { token: string }[]
    expect(list.length).toBeGreaterThan(0)
    expect(list.filter((s) => !kv.has(s.token))).toEqual([])
  })

  // Better Auth removes each other session from the list at once, so every removal but one gets a 429.
  it('signs out six other sessions at once', async () => {
    const email = 'many@sonic.test'
    expect((await call('POST', '/sign-up/email', { email, password: PASSWORD, name: 'M' })).status).toBe(200)
    const cookies: string[] = []
    for (let i = 0; i < 7; i++) {
      await pause(1100)
      const signIn = await call('POST', '/sign-in/email', { email, password: PASSWORD })
      expect(signIn.status).toBe(200)
      cookies.push(signIn.cookie!)
    }
    await pause(1100)

    expect((await call('POST', '/revoke-other-sessions', {}, cookies[0])).status).toBe(200)
    for (const cookie of cookies.slice(1)) {
      expect(await (await call('GET', '/get-session', undefined, cookie)).json()).toBeNull()
    }
    const sessions = (await (await call('GET', '/list-sessions', undefined, cookies[0])).json()) as unknown[]
    expect(sessions).toHaveLength(1)
  })
})

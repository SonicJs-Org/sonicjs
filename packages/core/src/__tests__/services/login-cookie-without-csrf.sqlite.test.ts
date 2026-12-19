/**
 * Sign-ins that finish on a GET redirect keep their session cookie when the browser sends no
 * `csrf_token`: a fresh browser, or any return from another site (the cookie is SameSite=Strict).
 * Whole app over real (better-sqlite3) D1; only outgoing fetches are stubbed.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { createSonicJSApp } from '../../app'
import { createTestD1, type TestD1 } from '../utils/d1-sqlite'
import { resetEmailService } from '../../services/email/email-service-singleton'

const ORIGIN = 'https://sonic.test'
let db: TestD1
let kv: Map<string, string>
let mails: string[]

const env = () => ({
  DB: db,
  CACHE_KV: {
    get: async (k: string) => kv.get(k) ?? null,
    put: async (k: string, v: string) => void kv.set(k, v),
    delete: async (k: string) => void kv.delete(k),
  },
  BETTER_AUTH_SECRET: 'test-better-auth-secret-at-least-32-chars',
  BETTER_AUTH_URL: ORIGIN,
  JWT_SECRET: 'test-jwt-secret-value-32-chars-long!!',
  GITHUB_CLIENT_ID: 'gh-id',
  GITHUB_CLIENT_SECRET: 'gh-secret',
})

const names = (res: Response) => res.headers.getSetCookie().map((c) => c.split('=')[0])
const live = (res: Response) =>
  res.headers.getSetCookie().filter((c) => !/max-age=0/i.test(c)).map((c) => c.split(';')[0]!)

function client() {
  const app = createSonicJSApp()
  const send = (path: string, init: RequestInit = {}) => Promise.resolve(app.request(`${ORIGIN}${path}`, init, env()))
  return {
    get: (path: string, cookies: string[] = []) => send(path, { headers: { Cookie: cookies.join('; ') } }),
    post: (path: string, body: unknown) =>
      send(path, { method: 'POST', headers: { Origin: ORIGIN, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  }
}

async function expectSignedIn(get: ReturnType<typeof client>['get'], res: Response, email: string) {
  expect(res.status).toBe(302)
  expect(names(res)).toContain('__Secure-better-auth.session_token')
  expect(names(res).filter((n) => n === 'csrf_token')).toHaveLength(1)
  const session = (await (await get('/auth/get-session', live(res))).json()) as { user?: { email: string } } | null
  expect(session?.user?.email).toBe(email)
}

beforeEach(() => {
  db = createTestD1()
  kv = new Map()
  mails = []
  db.raw.exec(`CREATE TABLE IF NOT EXISTS plugins (id TEXT PRIMARY KEY, settings TEXT)`)
  db.raw
    .prepare(`INSERT OR REPLACE INTO plugins (id, settings) VALUES ('email', ?)`)
    .run(JSON.stringify({ apiKey: 're_test', fromEmail: 'noreply@sonic.test' }))
  vi.stubGlobal('fetch', async (input: string | URL | Request, init?: { body?: string }) => {
    const url = String(input instanceof Request ? input.url : input)
    if (url.includes('api.resend.com')) {
      mails.push(JSON.parse(init!.body!).html)
      return Response.json({})
    }
    if (url.includes('login/oauth/access_token')) return Response.json({ access_token: 'gh-token', token_type: 'bearer', scope: 'user:email' })
    if (url.endsWith('/user/emails')) return Response.json([{ email: 'gh@sonic.test', primary: true, verified: true }])
    if (url.endsWith('/user')) return Response.json({ id: 42, login: 'gh', name: 'Git Hub', email: 'gh@sonic.test' })
    return new Response('{}', { status: 404 })
  })
  for (const level of ['error', 'warn', 'log'] as const) vi.spyOn(console, level).mockImplementation(() => {})
})

afterEach(() => {
  // The app keeps its EmailService, and its database, for the life of the process.
  resetEmailService()
  db.close()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

// The first request boots the whole app, which can pass the default 5s on a busy machine.
describe('sign-in that finishes on a redirect, without a csrf_token cookie', { timeout: 30_000 }, () => {
  it('magic link opened in a fresh browser', async () => {
    const { get, post } = client()
    const signUp = await post('/auth/sign-up/email', { email: 'link@sonic.test', password: 'correct-horse-battery-staple', name: 'L' })
    expect(signUp.status).toBe(200)
    expect((await post('/auth/sign-in/magic-link', { email: 'link@sonic.test', callbackURL: '/admin' })).status).toBe(200)
    const link = new URL(mails.at(-1)!.match(/href="([^"]+)"/)![1]!.replace(/&amp;/g, '&'))

    await expectSignedIn(get, await get(link.pathname + link.search), 'link@sonic.test')
  })

  it('return from a social provider', async () => {
    const { get, post } = client()
    const start = await post('/auth/sign-in/social', { provider: 'github', callbackURL: '/admin' })
    expect(start.status).toBe(200)
    const { url } = (await start.json()) as { url: string }
    const state = new URL(url).searchParams.get('state')!

    const back = await get(`/auth/callback/github?code=abc&state=${encodeURIComponent(state)}`, live(start))
    await expectSignedIn(get, back, 'gh@sonic.test')
  })
})

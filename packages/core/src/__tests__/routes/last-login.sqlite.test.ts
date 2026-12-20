/** Every way to sign in stamps `auth_user.last_login_at`; anything short of a sign-in does not. */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { Hono } from 'hono'
import { createAuth } from '../../auth/config'
import authRoutes from '../../routes/auth'
import { oauthProvidersPlugin } from '../../plugins/core-plugins/oauth-providers'
import { OAuthService } from '../../plugins/core-plugins/oauth-providers/oauth-service'
import { otpLoginPlugin } from '../../plugins/core-plugins/otp-login-plugin'
import { OTPService } from '../../plugins/core-plugins/otp-login-plugin/otp-service'
import { createTestD1, type TestD1 } from '../utils/d1-sqlite'
import { totpFromOtpauthUri } from '../utils/totp'
import type { Bindings } from '../../app'

const csrf = vi.hoisted(() => ({ fails: false }))
vi.mock('../../middleware', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../middleware')>()
  return {
    ...real,
    generateCsrfToken: async (secret: string) => {
      if (csrf.fails) throw new Error('csrf cookie failed')
      return real.generateCsrfToken(secret)
    },
  }
})

const ORIGIN = 'https://sonic.test'
const EMAIL = 'editor@sonic.test'
const PASSWORD = 'correct-horse-battery-staple'

let db: TestD1
let env: Bindings

const lastLogin = (email = EMAIL) =>
  (db.raw.prepare('SELECT last_login_at AS at FROM auth_user WHERE email = ?').get(email) as { at: number | null }).at
const forget = () => void db.raw.prepare('UPDATE auth_user SET last_login_at = NULL').run()

const jar = (cookies: string[]) => cookies.map((c) => c.split(';')[0]).join('; ')

async function auth(method: 'GET' | 'POST', path: string, body?: unknown, cookies: string[] = []) {
  const res = await createAuth(env, undefined, ORIGIN).handler(
    new Request(`${ORIGIN}/auth${path}`, {
      method,
      headers: { Origin: ORIGIN, 'Content-Type': 'application/json', Cookie: jar(cookies) },
      body: body === undefined ? undefined : JSON.stringify(body),
    }),
  )
  return { status: res.status, body: (await res.json().catch(() => null)) as any, cookies: res.headers.getSetCookie() }
}

const signUp = () => auth('POST', '/sign-up/email', { email: EMAIL, password: PASSWORD, name: 'Ed Itor' })
const signIn = (password = PASSWORD) => auth('POST', '/sign-in/email', { email: EMAIL, password })

async function enableTwoFactor() {
  const session = (await signUp()).cookies
  const { totpURI } = (await auth('POST', '/two-factor/enable', { password: PASSWORD }, session)).body
  const confirmed = await auth('POST', '/two-factor/verify-totp', { code: await totpFromOtpauthUri(totpURI) }, session)
  expect(confirmed.status).toBe(200)
  forget()
  return totpURI as string
}

function post(path: string, body: Record<string, string>, type: 'json' | 'form' = 'json') {
  const app = new Hono()
  otpLoginPlugin.register?.(app as never)
  app.route('/auth', authRoutes as never)
  return app.request(
    `${ORIGIN}${path}`,
    type === 'json'
      ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
      : { method: 'POST', body: new URLSearchParams(body) },
    env,
  )
}

beforeEach(() => {
  db = createTestD1()
  const kv = new Map<string, string>()
  env = {
    DB: db,
    CACHE_KV: {
      get: async (k: string) => kv.get(k) ?? null,
      put: async (k: string, v: string) => void kv.set(k, v),
      delete: async (k: string) => void kv.delete(k),
    },
    BETTER_AUTH_SECRET: 'test-better-auth-secret-at-least-32-chars',
    BETTER_AUTH_URL: ORIGIN,
    JWT_SECRET: 'test-jwt-secret-value-32-chars-long!!',
  } as unknown as Bindings
  for (const level of ['error', 'warn', 'log'] as const) vi.spyOn(console, level).mockImplementation(() => {})
})

afterEach(() => {
  csrf.fails = false
  vi.useRealTimers()
  vi.restoreAllMocks()
  db.close()
})

describe('last login — Better Auth sign-ins', () => {
  it('records a password sign-in in milliseconds, also over an existing session', async () => {
    const session = (await signUp()).cookies
    forget()
    const before = Date.now()
    expect((await auth('POST', '/sign-in/email', { email: EMAIL, password: PASSWORD }, session)).status).toBe(200)
    expect(lastLogin()).toBeGreaterThanOrEqual(before)
    expect(lastLogin()).toBeLessThanOrEqual(Date.now())
  })

  it('does not record a wrong password', async () => {
    await signUp()
    forget()
    expect((await signIn('not-the-password')).status).toBe(401)
    expect(lastLogin()).toBeNull()
  })

  it('records a two-factor sign-in only once the code is accepted', async () => {
    const totpURI = await enableTwoFactor()
    const challenge = await signIn()
    expect(challenge.body).toMatchObject({ twoFactorRedirect: true })
    expect(lastLogin()).toBeNull()

    expect((await auth('POST', '/two-factor/verify-totp', { code: 'wrong!' }, challenge.cookies)).status).not.toBe(200)
    expect(lastLogin()).toBeNull()

    const code = await totpFromOtpauthUri(totpURI)
    expect((await auth('POST', '/two-factor/verify-totp', { code }, challenge.cookies)).status).toBe(200)
    expect(lastLogin()).not.toBeNull()
  })

  it('records magic-link and email-code sign-ins', async () => {
    await signUp()
    const mails: string[] = []
    db.raw.exec(`CREATE TABLE IF NOT EXISTS plugins (id TEXT PRIMARY KEY, settings TEXT)`)
    db.raw
      .prepare(`INSERT INTO plugins (id, settings) VALUES ('email', ?)`)
      .run(JSON.stringify({ apiKey: 're_test', fromEmail: 'noreply@sonic.test' }))
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (_url, init) => {
      mails.push(JSON.parse(String(init?.body)).html)
      return new Response('{}')
    })

    await auth('POST', '/sign-in/magic-link', { email: EMAIL })
    const link = new URL(mails[0]!.match(/href="([^"]+)"/)![1]!)
    forget()
    await auth('GET', `/magic-link/verify${link.search}`)
    expect(lastLogin()).not.toBeNull()

    await auth('POST', '/email-otp/send-verification-otp', { email: EMAIL, type: 'sign-in' })
    const otp = mails[1]!.match(/\b\d{6}\b/)![0]
    forget()
    expect((await auth('POST', '/sign-in/email-otp', { email: EMAIL, otp })).status).toBe(200)
    expect(lastLogin()).not.toBeNull()
  })

  it('does not count a session refresh, a profile update or a password change', async () => {
    const session = (await signUp()).cookies
    forget()
    expect((await auth('POST', '/update-user', { name: 'New Name' }, session)).status).toBe(200)
    const changed = await auth(
      'POST',
      '/change-password',
      { currentPassword: PASSWORD, newPassword: `${PASSWORD}-2`, revokeOtherSessions: true },
      session,
    )
    expect(changed.status).toBe(200)
    expect(lastLogin()).toBeNull()

    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 2 * 24 * 60 * 60 * 1000 })
    const refreshed = await auth('GET', '/get-session', undefined, changed.cookies)
    expect(refreshed.body?.user?.email).toBe(EMAIL)
    expect(jar(refreshed.cookies)).toContain('session_token=') // the refresh did happen
    expect(lastLogin()).toBeNull()
  })

  it('keeps the later time when sign-ins finish out of order', async () => {
    await signUp()
    const later = Date.now() + 60_000
    db.raw.prepare('UPDATE auth_user SET last_login_at = ? WHERE email = ?').run(later, EMAIL)
    expect((await signIn()).status).toBe(200)
    expect(lastLogin()).toBe(later)
  })

  it('still signs in when the write fails', async () => {
    await signUp()
    const stamped = lastLogin()
    db.raw.exec(`CREATE TRIGGER no_stamp BEFORE UPDATE OF last_login_at ON auth_user BEGIN SELECT RAISE(ABORT, 'boom'); END`)
    expect((await signIn()).status).toBe(200)
    expect(lastLogin()).toBe(stamped)
  })
})

describe('last login — routes that mint their own session', () => {
  it('POST /auth/login', async () => {
    await signUp()
    forget()
    expect((await post('/auth/login', { email: EMAIL, password: PASSWORD })).status).toBe(200)
    expect(lastLogin()).not.toBeNull()
  })

  it('POST /auth/register', async () => {
    const body = { email: EMAIL, password: PASSWORD, firstName: 'Ed', lastName: 'Itor' }
    const res = await post('/auth/register', body)
    expect(res.status, await res.text()).toBe(201)
    expect(lastLogin()).not.toBeNull()
  })

  it('POST /auth/register/form', async () => {
    const body = { email: EMAIL, password: PASSWORD, firstName: 'Ed', lastName: 'Itor' }
    expect(await (await post('/auth/register/form', body, 'form')).text()).toContain('Account created successfully')
    expect(lastLogin()).not.toBeNull()
  })

  function invite() {
    db.raw
      .prepare(
        `INSERT INTO auth_user (id, email, first_name, last_name, role, is_active, invitation_token, invited_at, created_at, updated_at)
         VALUES ('u1', ?, 'Ed', 'Itor', 'viewer', 0, 'invite-token', ?, 0, 0)`,
      )
      .run(EMAIL, Date.now())
  }

  it('POST /auth/accept-invitation', async () => {
    invite()
    const body = { token: 'invite-token', password: PASSWORD, confirm_password: PASSWORD }
    const res = await post('/auth/accept-invitation', body, 'form')
    expect(res.headers.get('location'), await res.text()).toBe('/admin/content')
    expect(lastLogin()).not.toBeNull()
  })

  it('POST /auth/otp/verify', async () => {
    await signUp()
    forget()
    vi.spyOn(OTPService.prototype, 'verifyCode').mockResolvedValue({ valid: true } as never)
    const res = await post('/auth/otp/verify', { email: EMAIL, code: '123456' })
    expect(res.status, await res.text()).toBe(200)
    expect(lastLogin()).not.toBeNull()
  })

  it.each([
    ['/auth/register', 'json'],
    ['/auth/register/form', 'form'],
    ['/auth/accept-invitation', 'form'],
  ] as const)('%s records nothing when it fails after creating the account', async (path, type) => {
    if (path === '/auth/accept-invitation') invite()
    const body = { email: EMAIL, password: PASSWORD, firstName: 'Ed', lastName: 'Itor', token: 'invite-token', confirm_password: PASSWORD }
    csrf.fails = true
    const res = await post(path, body, type)
    const text = await res.text()
    // The form route reports errors in a 200 page.
    const succeeded = path === '/auth/register/form' ? text.includes('Account created') : res.ok || res.status === 302
    expect(succeeded, text).toBe(false)
    expect(db.raw.prepare('SELECT COUNT(*) AS n FROM auth_user WHERE email = ? AND password_hash IS NOT NULL').get(EMAIL)).toEqual({ n: 1 })
    expect(lastLogin()).toBeNull()
  })

  it.each(['linked', 'matched by email', 'new user'])('OAuth callback: %s', async (branch) => {
    db.raw.exec(`CREATE TABLE IF NOT EXISTS plugins (id TEXT PRIMARY KEY, settings TEXT)`)
    db.raw
      .prepare(`INSERT INTO plugins (id, settings) VALUES ('oauth-providers', ?)`)
      .run(JSON.stringify({ providers: { github: { enabled: true, clientId: 'cid', clientSecret: 'secret' } } }))
    if (branch !== 'new user') await signUp()
    forget()
    const user = db.raw.prepare('SELECT id, email, role, is_active FROM auth_user WHERE email = ?').get(EMAIL) as { id: string } | undefined
    const stub = OAuthService.prototype
    vi.spyOn(stub, 'exchangeCode').mockResolvedValue({ access_token: 'at' } as never)
    vi.spyOn(stub, 'fetchUserProfile').mockResolvedValue({ providerAccountId: 'gh-1', email: EMAIL, name: 'Ed Itor' } as never)
    vi.spyOn(stub, 'findOAuthAccount').mockResolvedValue(branch === 'linked' ? ({ id: 'oa-1', user_id: user!.id } as never) : null)
    vi.spyOn(stub, 'updateOAuthTokens').mockResolvedValue(undefined as never)
    vi.spyOn(stub, 'findUserByEmail').mockResolvedValue((user ?? null) as never)
    vi.spyOn(stub, 'createOAuthAccount').mockResolvedValue(undefined as never)

    const app = new Hono()
    oauthProvidersPlugin.register?.(app as never)
    const res = await app.request('/auth/oauth/github/callback?code=abc&state=s', { headers: { Cookie: 'oauth_state=s' } }, env)
    expect(res.headers.get('location')).toBe('/admin')
    expect(lastLogin()).not.toBeNull()
  })
})

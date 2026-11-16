// Reset links must point at this site, never at the request's Origin header.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { Hono } from 'hono'
import authRoutes from '../../routes/auth'
import { userRoutes as adminUserRoutes } from '../../routes/admin-users'

vi.mock('../../middleware', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../middleware')>()),
  requireAuth: () => async (_c: unknown, next: () => Promise<void>) => next(),
  requireRole: () => async (_c: unknown, next: () => Promise<void>) => next(),
}))
import { setEmailService, resetEmailService } from '../../services/email/email-service-singleton'
import { createTestD1, type TestD1 } from '../utils/d1-sqlite'

const SITE = 'https://sonic.test'
const EVIL = 'https://evil.example'
const EMAIL = 'victim@reset.test'

let db: TestD1
let sent: Array<{ html: string; text: string }>

function makeApp(env: Record<string, unknown>) {
  const app = new Hono()
  app.use('*', async (c, next) => {
    c.env = { DB: db, JWT_SECRET: 'test-jwt-secret-value-32-chars-long!!', ...env } as never
    await next()
  })
  app.route('/auth', authRoutes)
  return app
}

function requestReset(app: Hono, url = `${SITE}/auth/request-password-reset`) {
  return app.request(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: EVIL },
    body: new URLSearchParams({ email: EMAIL }),
  })
}

function sentLink(): string {
  expect(sent).toHaveLength(1)
  const match = sent[0]!.text.match(/https?:\/\/\S+/)
  expect(match).toBeTruthy()
  return match![0]
}

beforeEach(() => {
  db = createTestD1()
  sent = []
  setEmailService({ send: vi.fn(async (msg: { html: string; text: string }) => void sent.push(msg)) } as never)
  db.raw
    .prepare(
      `INSERT INTO auth_user (id, email, first_name, last_name, role, is_active, created_at, updated_at)
       VALUES ('u-1', ?, 'Vic', 'Tim', 'viewer', 1, ?, ?)`,
    )
    .run(EMAIL, Date.now(), Date.now())
  vi.spyOn(console, 'error').mockImplementation(() => {})
  vi.spyOn(console, 'warn').mockImplementation(() => {})
})

afterEach(() => {
  resetEmailService()
  db.close()
  vi.restoreAllMocks()
})

describe('password reset link origin', () => {
  it('uses BETTER_AUTH_URL, not the Origin header', async () => {
    const res = await requestReset(makeApp({ BETTER_AUTH_URL: `${SITE}/` }))
    expect(res.status).toBe(200)
    const link = sentLink()
    expect(link.startsWith(`${SITE}/auth/reset-password?token=`)).toBe(true)
    expect(link).not.toContain('evil.example')
  })

  it('falls back to the URL the request was served on, not the Origin header', async () => {
    const res = await requestReset(makeApp({}), 'https://cms.example.org/auth/request-password-reset')
    expect(res.status).toBe(200)
    const link = sentLink()
    expect(link.startsWith('https://cms.example.org/auth/reset-password?token=')).toBe(true)
    expect(link).not.toContain('evil.example')
  })

  it.each(['not a url', 'localhost:8787'])('falls back to the request URL when BETTER_AUTH_URL is %j', async (configured) => {
    const res = await requestReset(makeApp({ BETTER_AUTH_URL: configured }), 'https://cms.example.org/auth/request-password-reset')
    expect(res.status).toBe(200)
    expect(sentLink().startsWith('https://cms.example.org/auth/reset-password?token=')).toBe(true)
  })
})

describe('invitation link origin', () => {
  it('admin invite and resend links use BETTER_AUTH_URL, not the Origin header', async () => {
    const app = new Hono()
    app.use('*', async (c, next) => {
      c.env = { DB: db, BETTER_AUTH_URL: SITE } as never
      c.set('user' as never, { userId: 'u-1', email: EMAIL, role: 'admin' } as never)
      await next()
    })
    app.route('/admin', adminUserRoutes)
    const headers = { 'Content-Type': 'application/x-www-form-urlencoded', Origin: EVIL }
    const invited = await app.request(`${SITE}/admin/invite-user`, {
      method: 'POST',
      headers,
      body: new URLSearchParams({ email: 'new@reset.test', first_name: 'New', last_name: 'User', role: 'viewer' }),
    })
    expect(invited.status).toBe(200)
    const body = (await invited.json()) as { invitation_link: string; user: { id: string } }
    expect(body.invitation_link.startsWith(`${SITE}/auth/accept-invitation?token=`)).toBe(true)

    const resent = await app.request(`${SITE}/admin/resend-invitation/${body.user.id}`, { method: 'POST', headers })
    expect(resent.status).toBe(200)
    const again = (await resent.json()) as { invitation_link: string }
    expect(again.invitation_link.startsWith(`${SITE}/auth/accept-invitation?token=`)).toBe(true)
    expect(again.invitation_link).not.toBe(body.invitation_link)
  })
})

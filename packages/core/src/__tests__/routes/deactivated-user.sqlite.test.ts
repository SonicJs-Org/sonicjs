/** Deactivating or deleting a user ends their access: sessions, sign-in and bearer tokens, through the whole app. */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { emailOTP } from 'better-auth/plugins/email-otp'
import { magicLink } from 'better-auth/plugins/magic-link'
import { createSonicJSApp } from '../../app'
import { AuthManager } from '../../middleware/auth'
import { API_KEY_QUERYABLE, ApiKeyService } from '../../plugins/core-plugins/api-keys-plugin/services/api-key-service'
import { RbacService } from '../../services/rbac'
import { createTestD1, type TestD1 } from '../utils/d1-sqlite'

const ORIGIN = 'http://localhost'
const PASSWORD = 'correct-horse-battery'
const ADMIN = 'admin@sonic.test'
const USER = 'user@sonic.test'

let db: TestD1
let env: any
let app: ReturnType<typeof createSonicJSApp>
let admin: string

const cookies = (res: Response) =>
  res.headers.getSetCookie().map((c) => c.split(';')[0]!).filter((c) => c.includes('session_token=')).join('; ')

function send(method: string, path: string, opts: { cookie?: string; bearer?: string; json?: unknown; form?: Record<string, string> } = {}) {
  const headers: Record<string, string> = { Origin: ORIGIN, Accept: 'application/json' }
  if (opts.cookie) headers.Cookie = opts.cookie
  if (opts.bearer) headers.Authorization = `Bearer ${opts.bearer}`
  if (opts.json !== undefined) headers['Content-Type'] = 'application/json'
  const body = opts.json !== undefined ? JSON.stringify(opts.json) : opts.form ? new URLSearchParams(opts.form) : undefined
  return app.fetch(new Request(ORIGIN + path, { method, headers, body }), env, { waitUntil() {}, passThroughOnException() {} } as never)
}

const signIn = (email: string) => send('POST', '/auth/sign-in/email', { json: { email, password: PASSWORD } })
const canReadUsers = async (auth: { cookie?: string; bearer?: string }) => (await send('GET', '/admin/users', auth)).status === 200
const idOf = (email: string) => (db.raw.prepare('SELECT id FROM auth_user WHERE email = ?').get(email) as { id: string }).id
const tokenOf = (cookie: string) => decodeURIComponent(cookie.split('=')[1]!).split('.')[0]!
const setActive = async (active: boolean, id = idOf(USER)) =>
  expect((await send('POST', `/admin/users/${id}/toggle`, { cookie: admin, json: { active } })).status).toBe(200)
/** Runs `work` as if it happened a minute ago: JWTs only store whole seconds. */
async function aMinuteAgo<T>(work: () => Promise<T>): Promise<T> {
  const { now } = Date
  const clock = vi.spyOn(Date, 'now').mockImplementation(() => now() - 60_000)
  try { return await work() } finally { clock.mockRestore() }
}
const bearerFor = async (email: string) =>
  ((await (await send('POST', '/auth/login', { json: { email, password: PASSWORD } })).json()) as { token: string }).token
const deactivateInDb = () => void db.raw.prepare('UPDATE auth_user SET is_active = 0 WHERE email = ?').run(USER)

const invite = () =>
  db.raw
    .prepare(
      `INSERT INTO auth_user (id, email, first_name, last_name, role, is_active, invitation_token, invited_at, created_at, updated_at)
       VALUES ('invitee', 'invitee@sonic.test', 'In', 'Vitee', 'viewer', 0, 'invite-token', ?, 0, 0)`,
    )
    .run(Date.now())
const acceptInvitation = () =>
  send('POST', '/auth/accept-invitation', { form: { token: 'invite-token', password: PASSWORD, confirm_password: PASSWORD } })

/** An administrator, so that losing access is down to the account's status and not its role. */
async function createAdmin(email: string) {
  expect((await send('POST', '/auth/sign-up/email', { json: { email, password: PASSWORD, name: 'Some One' } })).status).toBe(200)
  await new RbacService(db as never).setUserRoles(idOf(email), ['role-admin'])
}

beforeEach(async () => {
  for (const level of ['error', 'warn', 'log'] as const) vi.spyOn(console, level).mockImplementation(() => {})
  db = createTestD1()
  const kv = new Map<string, string>()
  env = {
    DB: db,
    CACHE_KV: {
      get: async (k: string) => kv.get(k) ?? null,
      put: async (k: string, v: string) => void kv.set(k, v),
      delete: async (k: string) => void kv.delete(k),
      list: async () => ({ keys: [] }),
    },
    BETTER_AUTH_SECRET: 'test-better-auth-secret-at-least-32-chars',
    JWT_SECRET: 'test-jwt-secret-value-32-chars-long!!',
    ENVIRONMENT: 'development',
  }
  app = createSonicJSApp({} as never)
  await new RbacService(db as never).ensureSystemRbacSeed()
  await createAdmin(ADMIN)
  await createAdmin(USER)
  admin = cookies(await signIn(ADMIN))
  expect(await canReadUsers({ cookie: admin })).toBe(true)
})

afterEach(() => {
  vi.restoreAllMocks()
  db.close()
})

describe('ending access from the Users screen', () => {
  const ways: Array<[string, () => Promise<Response>]> = [
    ['deactivate button', () => send('POST', `/admin/users/${idOf(USER)}/toggle`, { cookie: admin, json: { active: false } })],
    ['edit form', () => send('PUT', `/admin/users/${idOf(USER)}`, { cookie: admin, form: { email: USER, role: 'role-admin' } })],
    ['soft delete', () => send('DELETE', `/admin/users/${idOf(USER)}`, { cookie: admin, json: {} })],
    ['hard delete', () => send('DELETE', `/admin/users/${idOf(USER)}`, { cookie: admin, json: { hardDelete: true } })],
  ]

  it.each(ways)('%s ends every session at once and refuses a new sign-in', async (_name, end) => {
    const first = cookies(await signIn(USER))
    const second = cookies(await signIn(USER))
    expect(await canReadUsers({ cookie: first })).toBe(true)

    expect((await end()).status).toBe(200)
    // Before any request with them: a refused request deletes its own session.
    for (const cookie of [first, second]) expect(await env.CACHE_KV.get(tokenOf(cookie))).toBeNull()
    expect(await canReadUsers({ cookie: first })).toBe(false)
    expect(await canReadUsers({ cookie: second })).toBe(false)
    expect((await signIn(USER)).status).toBeGreaterThanOrEqual(400)
    expect(await canReadUsers({ cookie: admin })).toBe(true)
  })

  it.each(ways.slice(0, 3))('%s, then reactivate: the old session stays ended, a new sign-in works', async (_name, end) => {
    const old = cookies(await signIn(USER))
    await end()
    await send('POST', `/admin/users/${idOf(USER)}/toggle`, { cookie: admin, json: { active: true } })
    const me = async (cookie: string) => (await send('GET', '/auth/me', { cookie })).status
    expect(await me(old)).toBe(401)
    expect(await me(cookies(await signIn(USER)))).toBe(200)
  })

  it.each([
    ['toggle', () => send('POST', '/admin/users/invitee/toggle', { cookie: admin, json: { active: true } })],
    ['edit form', () => send('PUT', '/admin/users/invitee', { cookie: admin, form: { email: 'invitee@sonic.test', role: 'role-admin', is_active: '1' } })],
  ])('activating an invitee by %s uses up the invitation', async (_name, activate) => {
    invite()
    await activate()
    expect(db.raw.prepare(`SELECT is_active, invitation_token FROM auth_user WHERE id = 'invitee'`).get()).toEqual({ is_active: 1, invitation_token: null })
  })

  it.each([
    ['soft delete', () => send('DELETE', '/admin/users/invitee', { cookie: admin, json: {} })],
    ['deactivate', () => send('POST', '/admin/users/invitee/toggle', { cookie: admin, json: { active: false } })],
    [
      'edit form, on an active account that still has one',
      () => {
        db.raw.prepare(`UPDATE auth_user SET is_active = 1 WHERE id = 'invitee'`).run()
        return send('PUT', '/admin/users/invitee', { cookie: admin, form: { email: 'invitee@sonic.test', role: 'role-admin' } })
      },
    ],
  ])('an unused invitation stops working: %s', async (_name, end) => {
    invite()
    expect((await end()).status).toBe(200)
    expect((await acceptInvitation()).status).toBe(400)
    expect(db.raw.prepare(`SELECT is_active FROM auth_user WHERE id = 'invitee'`).get()).toEqual({ is_active: 0 })
  })

  it('editing a pending invitee keeps their invitation', async () => {
    invite()
    await send('PUT', '/admin/users/invitee', { cookie: admin, form: { email: 'invitee@sonic.test', first_name: 'New', role: 'role-admin' } })
    expect((await acceptInvitation()).headers.get('location')).toBe('/admin/content')
  })

  it('an invitation withdrawn while it is being accepted does not activate the account', async () => {
    invite()
    const { batch } = db
    db.batch = (async (statements: never) => {
      db.batch = batch
      expect((await send('DELETE', '/admin/users/invitee', { cookie: admin, json: {} })).status).toBe(200)
      return batch.call(db, statements)
    }) as never
    const res = await acceptInvitation()
    expect(res.status).toBe(400)
    expect(res.headers.get('set-cookie') ?? '').not.toContain('auth_token=')
    expect(db.raw.prepare(`SELECT is_active FROM auth_user WHERE id = 'invitee'`).get()).toEqual({ is_active: 0 })
    expect(db.raw.prepare(`SELECT COUNT(*) AS n FROM auth_account WHERE user_id = 'invitee'`).get()).toEqual({ n: 0 })
  })

  it('a late invitation form does not replace the password an administrator set', async () => {
    invite()
    const { batch } = db
    const form = { email: 'invitee@sonic.test', role: 'role-admin', is_active: '1', new_password: 'set-by-the-admin', confirm_password: 'set-by-the-admin' }
    db.batch = (async (statements: never) => {
      db.batch = batch
      await send('PUT', '/admin/users/invitee', { cookie: admin, form })
      return batch.call(db, statements)
    }) as never
    await acceptInvitation()
    const status = async (password: string) =>
      (await send('POST', '/auth/sign-in/email', { json: { email: 'invitee@sonic.test', password } })).status
    expect(await status('set-by-the-admin')).toBe(200)
    expect(await status(PASSWORD)).toBe(401)
  })

  it('sending the invitation form twice lands on the admin page both times', async () => {
    invite()
    const both = await Promise.all([acceptInvitation(), acceptInvitation()])
    expect(both.map((res) => res.headers.get('location'))).toEqual(['/admin/content', '/admin/content'])
    expect(both.filter((res) => (res.headers.get('set-cookie') ?? '').includes('auth_token='))).toHaveLength(1)
  })

  it('cancelling an invitation does not delete the account once it was accepted', async () => {
    invite()
    const { prepare } = db
    db.prepare = ((sql: string) => {
      if (sql.startsWith('DELETE FROM auth_user')) {
        db.raw.prepare(`UPDATE auth_user SET is_active = 1, invitation_token = NULL WHERE id = 'invitee'`).run()
      }
      return prepare.call(db, sql)
    }) as never
    expect((await send('DELETE', '/admin/cancel-invitation/invitee', { cookie: admin })).status).toBe(404)
    expect(db.raw.prepare(`SELECT is_active FROM auth_user WHERE id = 'invitee'`).get()).toEqual({ is_active: 1 })
  })

  it('an invitation withdrawn while it is being resent stays withdrawn', async () => {
    invite()
    const { prepare } = db
    db.prepare = ((sql: string) => {
      if (/UPDATE auth_user SET\s+invitation_token = \?/.test(sql)) {
        db.raw.prepare(`UPDATE auth_user SET invitation_token = NULL WHERE id = 'invitee'`).run()
      }
      return prepare.call(db, sql)
    }) as never
    expect((await send('POST', '/admin/resend-invitation/invitee', { cookie: admin })).status).toBe(404)
    expect(db.raw.prepare(`SELECT invitation_token FROM auth_user WHERE id = 'invitee'`).get()).toEqual({ invitation_token: null })
  })

  it('an invitation can still be resent and accepted', async () => {
    invite()
    const res = await send('POST', '/admin/resend-invitation/invitee', { cookie: admin })
    expect(res.status).toBe(200)
    const token = new URL(((await res.json()) as { invitation_link: string }).invitation_link).searchParams.get('token')!
    const accepted = await send('POST', '/auth/accept-invitation', { form: { token, password: PASSWORD, confirm_password: PASSWORD } })
    expect(accepted.headers.get('location')).toBe('/admin/content')
  })

  it('ends sessions the app stores in D1 too, so reactivating does not bring one back', async () => {
    app = createSonicJSApp({ auth: { extendBetterAuth: (o: any) => ({ ...o, session: { ...o.session, storeSessionInDatabase: true } }) } } as never)
    const old = cookies(await signIn(USER))
    expect(await canReadUsers({ cookie: old })).toBe(true)
    for (const active of [false, true]) {
      expect((await send('POST', `/admin/users/${idOf(USER)}/toggle`, { cookie: admin, json: { active } })).status).toBe(200)
    }
    expect(await canReadUsers({ cookie: old })).toBe(false)
    expect(await canReadUsers({ cookie: cookies(await signIn(USER)) })).toBe(true)
  })

  it.each([[false], [true]])('the edit form saves the status and the new password together or not at all (activating: %s)', async (activate) => {
    if (activate) await setActive(false)
    const { batch } = db
    db.batch = (async () => { throw new Error('D1 down') }) as never
    const form = { email: USER, role: 'role-admin', new_password: 'another-battery-staple', confirm_password: 'another-battery-staple', ...(activate ? { is_active: '1' } : {}) }
    const save = async () => (await send('PUT', `/admin/users/${idOf(USER)}`, { cookie: admin, form })).text()
    const isActive = () => (db.raw.prepare('SELECT is_active AS a FROM auth_user WHERE email = ?').get(USER) as { a: number }).a
    expect(await save()).toContain('Failed to update user')
    expect(isActive()).toBe(activate ? 0 : 1)
    db.batch = batch
    expect(await save()).toContain('User updated successfully!')
    expect(isActive()).toBe(activate ? 1 : 0)
  })

  it.each([
    ['the button', () => setActive(true)],
    ['the edit form', () => send('PUT', `/admin/users/${idOf(USER)}`, { cookie: admin, form: { email: USER, role: 'role-admin', is_active: '1', profile_display_name: 'Changed' } })],
  ])('reactivating by %s waits before switching the account on, not after', async (_name, reactivate) => {
    await setActive(false)
    const isActive = () => (db.raw.prepare('SELECT is_active AS a FROM auth_user WHERE email = ?').get(USER) as { a: number }).a
    const whenWaiting: number[] = []
    const { setTimeout: real } = globalThis
    const timer = vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: () => void, ms?: number) => {
      whenWaiting.push(isActive())
      return real(fn, ms)
    }) as never)
    await reactivate()
    timer.mockRestore()
    expect(isActive()).toBe(1)
    expect(new Set(whenWaiting)).toEqual(new Set([0]))
  })

  it.each([
    ['the button', () => setActive(true)],
    ['the edit form', () => send('PUT', `/admin/users/${idOf(USER)}`, { cookie: admin, form: { email: USER, role: 'role-admin', is_active: '1' } })],
  ])('a session that could not be deleted stays ended after reactivation by %s', async (_name, reactivate) => {
    const old = cookies(await signIn(USER))
    const { put, delete: remove } = env.CACHE_KV
    env.CACHE_KV.put = env.CACHE_KV.delete = async () => { throw new Error('KV down') }
    await setActive(false)
    Object.assign(env.CACHE_KV, { put, delete: remove })
    expect(await env.CACHE_KV.get(tokenOf(old))).not.toBeNull()
    await reactivate()
    const me = async (cookie: string) => (await send('GET', '/auth/me', { cookie })).status
    expect(await me(old)).toBe(401)
    expect(await me(cookies(await signIn(USER)))).toBe(200)
  })

  it('a sign-in that finishes after the deactivation stays ended after reactivation', async () => {
    // Sessions in D1: with KV, Better Auth has a marker of its own that would refuse this one.
    delete env.CACHE_KV
    admin = cookies(await signIn(ADMIN))
    const { prepare } = db
    db.prepare = ((sql: string) => {
      if (/insert into "auth_session"/i.test(sql)) {
        db.prepare = prepare
        db.raw.prepare('UPDATE auth_user SET is_active = 0 WHERE email = ?').run(USER)
        db.raw.prepare('DELETE FROM auth_session WHERE user_id = ?').run(idOf(USER))
      }
      return prepare.call(db, sql)
    }) as never
    const late = await aMinuteAgo(async () => cookies(await signIn(USER)))
    expect(db.raw.prepare('SELECT COUNT(*) AS n FROM auth_session WHERE user_id = ?').get(idOf(USER))).toEqual({ n: 1 })
    await setActive(true)
    expect(await canReadUsers({ cookie: late })).toBe(false)
    expect(await canReadUsers({ cookie: cookies(await signIn(USER)) })).toBe(true)
  })

  it('accepting an invitation does not bring back access the account had before', async () => {
    invite()
    const old = await aMinuteAgo(() => AuthManager.generateToken('invitee', 'invitee@sonic.test', 'admin', env.JWT_SECRET, 3600))
    const jwt = (await acceptInvitation()).headers.getSetCookie().find((c) => c.startsWith('auth_token='))!.split(/[=;]/)[1]!
    const me = async (bearer: string) => (await send('GET', '/auth/me', { bearer })).status
    expect(await me(old)).toBe(401)
    expect(await me(jwt)).toBe(200)
  })

  it('a bearer token from before the deactivation stays refused, and cannot be exchanged', async () => {
    const old = await aMinuteAgo(() => bearerFor(USER))
    const verified = (token: string) => AuthManager.verifyAuthRequest({ env, req: { header: () => `Bearer ${token}` } } as never)
    expect(await canReadUsers({ bearer: old })).toBe(true)
    expect((await send('POST', '/auth/refresh', { bearer: old })).status).toBe(200)
    await setActive(false)
    await setActive(true)
    expect(await canReadUsers({ bearer: old })).toBe(false)
    expect(await verified(old)).toBeNull()
    expect((await send('POST', '/auth/refresh', { bearer: old })).status).toBe(401)
    const fresh = await bearerFor(USER)
    expect(await canReadUsers({ bearer: fresh })).toBe(true)
    expect((await verified(fresh))?.email).toBe(USER)
  })

  it('a token issued in the same second as the reactivation, but before it, is refused', async () => {
    const start = Math.floor(Date.now() / 1000) * 1000 + 1000
    await new Promise((resolve) => setTimeout(resolve, start - Date.now()))
    const old = await AuthManager.generateToken(idOf(USER), USER, 'admin', env.JWT_SECRET, 3600)
    db.raw.prepare('UPDATE auth_user SET is_active = 0 WHERE email = ?').run(USER)
    await setActive(true)
    expect(await canReadUsers({ bearer: old })).toBe(false)
    expect(await canReadUsers({ bearer: await bearerFor(USER) })).toBe(true)
  })

  it('an API key from before the deactivation stays refused, a new one works', async () => {
    await db.applyScalarSchema('api_key', API_KEY_QUERYABLE)
    const service = new ApiKeyService(db as never, 'default')
    await service.create({ userId: idOf(ADMIN), name: 'other' })
    const { key: old } = await service.create({ userId: idOf(USER), name: 'old' })
    expect((await service.resolve(old))?.email).toBe(USER)
    await setActive(false)
    expect(await service.resolve(old)).toBeNull()
    expect(await service.countForUser(idOf(USER))).toBe(1)
    await setActive(true)
    expect(await service.resolve(old)).toBeNull()
    expect(await service.countForUser(idOf(USER))).toBe(0)
    expect(await service.list(idOf(USER))).toEqual([])
    expect(await service.list(idOf(ADMIN))).toHaveLength(1)
    expect((await service.resolve((await service.create({ userId: idOf(USER), name: 'new' })).key))?.email).toBe(USER)
  })

  describe('a password reset link', () => {
    const NEW = 'another-horse-battery'
    const link = () =>
      (db.raw.prepare('SELECT password_reset_token AS t FROM auth_user WHERE email = ?').get(USER) as { t: string | null }).t
    const request = () => send('POST', '/auth/request-password-reset', { form: { email: USER } })
    const use = (token: string) => send('POST', '/auth/reset-password', { form: { token, password: NEW, confirm_password: NEW } })
    const canSignInWith = async (password: string) =>
      (await send('POST', '/auth/sign-in/email', { json: { email: USER, password } })).status === 200

    it.each(ways.slice(0, 3))('from before a deactivation by %s does not work after reactivation', async (_name, end) => {
      await request()
      const token = link()!
      expect(token).toBeTruthy()
      await end()
      await setActive(true)
      expect((await use(token)).status).toBe(400)
      expect(await canSignInWith(PASSWORD)).toBe(true)
    })

    it('still works while the account stays active, once', async () => {
      await request()
      const token = link()!
      await setActive(true)
      expect((await use(token)).status).toBe(302)
      expect(await canSignInWith(NEW)).toBe(true)
      expect((await use(token)).status).toBe(400)
    })

    it('is not created for a user deactivated while it is being requested', async () => {
      const { prepare } = db
      db.prepare = ((sql: string) => {
        if (sql.includes('password_reset_token = ?')) deactivateInDb()
        return prepare.call(db, sql)
      }) as never
      const res = await request()
      expect(res.status).toBe(200)
      expect(await res.text()).not.toContain('reset_link')
      expect(link()).toBeNull()
    })

    it('is not made for an email address that changes meanwhile', async () => {
      const { prepare } = db
      db.prepare = ((sql: string) => {
        if (/password_reset_token = \?/.test(sql)) db.raw.prepare(`UPDATE auth_user SET email = 'new@sonic.test' WHERE email = ?`).run(USER)
        return prepare.call(db, sql)
      }) as never
      expect((await request()).status).toBe(200)
      expect(db.raw.prepare(`SELECT password_reset_token AS t FROM auth_user WHERE email = 'new@sonic.test'`).get()).toEqual({ t: null })
    })

    it('does not set a password when the user is deactivated while it is being used', async () => {
      await request()
      const { batch } = db
      db.batch = (async (statements: never) => {
        db.batch = batch
        deactivateInDb()
        return batch.call(db, statements)
      }) as never
      expect((await use(link()!)).status).toBe(400)
      await setActive(true)
      expect(await canSignInWith(NEW)).toBe(false)
      expect(await canSignInWith(PASSWORD)).toBe(true)
    })
  })

  describe('emailed sign-in links and codes', () => {
    const pending = () => (db.raw.prepare('SELECT COUNT(*) AS n FROM auth_verification').get() as { n: number }).n
    const store = (identifier: string, value: string) =>
      db.raw
        .prepare('INSERT INTO auth_verification (id, identifier, value, expires_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)')
        .run(crypto.randomUUID(), identifier, value, Date.now() + 600_000, Date.now(), Date.now())
    const link = (token = 'link-token', email = USER) => store(`magic-link:${token}`, JSON.stringify({ type: 'magic-link', email }))
    const code = (type: string, email = USER) => store(`${type}-otp-${email}`, '123456:0')
    const useLink = (token = 'link-token') => send('GET', `/auth/magic-link/verify?token=${token}`)
    const useCode = (email = USER) => send('POST', '/auth/sign-in/email-otp', { json: { email, otp: '123456' } })
    const resetByCode = () => send('POST', '/auth/email-otp/reset-password', { json: { email: USER, otp: '123456', password: 'another-horse-battery' } })
    const passwordSignIn = async () => (await signIn(USER)).status

    it('work for an active account', async () => {
      link()
      expect((await useLink()).status).toBe(200)
      code('sign-in')
      expect((await useCode()).status).toBe(200)
      code('forget-password')
      expect((await resetByCode()).status).toBe(200)
    })

    it.each(ways.slice(0, 3))('from before a deactivation by %s do not work after reactivation, others are kept', async (_name, end) => {
      link()
      code('sign-in')
      code('forget-password')
      link('other-token', ADMIN)
      code('sign-in', ADMIN)
      await end()
      expect(pending()).toBe(2)
      await setActive(true)
      expect(cookies(await useLink())).toBe('')
      expect(cookies(await useCode())).toBe('')
      expect((await resetByCode()).status).toBe(400)
      expect(await passwordSignIn()).toBe(200)
      expect((await useLink('other-token')).status).toBe(200)
    })

    it('stored while the account was inactive do not work after reactivation', async () => {
      await setActive(false)
      link()
      code('sign-in')
      await setActive(true)
      expect(pending()).toBe(0)
    })

    it('are cancelled when the app stores their identifiers hashed', async () => {
      app = createSonicJSApp({ auth: { extendBetterAuth: (o: any) => ({ ...o, verification: { ...o.verification, storeIdentifier: 'hashed' } }) } } as never)
      for (const type of ['sign-in', 'forget-password']) {
        await send('POST', '/auth/email-otp/send-verification-otp', { json: { email: USER, type } })
      }
      link()
      expect(pending()).toBe(3)
      expect(db.raw.prepare(`SELECT COUNT(*) AS n FROM auth_verification WHERE identifier LIKE '%-otp-%'`).get()).toEqual({ n: 0 })
      await setActive(false)
      expect(pending()).toBe(0)
    })

    it.each(['the deactivation', 'the reactivation'])('stored hashed are cancelled by %s, even when KV fails', async (by) => {
      app = createSonicJSApp({ auth: { extendBetterAuth: (o: any) => ({ ...o, verification: { ...o.verification, storeIdentifier: 'hashed' } }) } } as never)
      if (by === 'the reactivation') db.raw.prepare('UPDATE auth_user SET is_active = 0 WHERE email = ?').run(USER)
      store('x', 'x')
      db.raw.prepare('DELETE FROM auth_verification').run()
      const hashed = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`sign-in-otp-${USER}`))).toString('base64url')
      store(hashed, '123456:0')
      // Ending the sessions fails; that must not keep the codes.
      const { get } = env.CACHE_KV
      let failed = 0
      env.CACHE_KV.get = async (k: string) => {
        if (k.includes(idOf(USER))) { failed++; throw new Error('KV down') }
        return get(k)
      }
      await setActive(by === 'the reactivation')
      env.CACHE_KV.get = get
      expect(failed).toBeGreaterThan(0)
      expect(pending()).toBe(0)
    })

    it('do not create the account again once it is permanently deleted', async () => {
      link()
      code('sign-in')
      const id = idOf(USER)
      expect((await send('DELETE', `/admin/users/${id}`, { cookie: admin, json: { hardDelete: true } })).status).toBe(200)
      expect(cookies(await useLink())).toBe('')
      expect(cookies(await useCode())).toBe('')
      expect(db.raw.prepare('SELECT id FROM auth_user WHERE email = ?').get(USER)).toBeUndefined()
    })

    it('are answered the same for an inactive account as for an active one, whatever is sent', async () => {
      const reset = '/auth/email-otp/reset-password'
      const requests: [string, Record<string, unknown>][] = [
        ['/auth/sign-in/magic-link', {}],
        ['/auth/sign-in/magic-link', { callbackURL: 'https://evil.example' }],
        ...['sign-in', 'forget-password', 'email-verification', 'change-email', 'bogus'].map(
          (type): [string, Record<string, unknown>] => ['/auth/email-otp/send-verification-otp', { type }],
        ),
        ['/auth/email-otp/request-password-reset', {}],
        ['/auth/forget-password/email-otp', {}],
        ['/auth/sign-in/email-otp', { otp: '000000' }],
        ['/auth/sign-in/email-otp', {}],
        ['/auth/email-otp/verify-email', { otp: '000000' }],
        [reset, { otp: '000000', password: 'x' }],
        [reset, { otp: '000000', password: 'long-enough-password' }],
        [reset, { otp: 1 }],
      ]
      const answers = async () => {
        const all: unknown[] = []
        for (const [path, body] of requests) {
          db.raw.prepare('DELETE FROM auth_verification').run()
          const res = await send('POST', path, { json: { email: USER, ...body } })
          all.push([path, body, res.status, await res.text()])
        }
        return all
      }
      const active = await answers()
      await setActive(false)
      expect(await answers()).toEqual(active)
    })

    it('count wrong codes for an inactive account as for an active one', async () => {
      const guesses = async () => {
        db.raw.prepare('DELETE FROM auth_verification').run()
        code('sign-in')
        const answers: unknown[] = []
        for (let i = 0; i < 5; i++) {
          const res = await send('POST', '/auth/sign-in/email-otp', { json: { email: USER, otp: '000000' } })
          answers.push([res.status, await res.text()])
        }
        return answers
      }
      const active = await guesses()
      expect(active[3]).not.toEqual(active[0])
      await setActive(false)
      expect(await guesses()).toEqual(active)
    })

    it.each([
      ['signing in', 'sign-in', '/auth/sign-in/email-otp', {}],
      ['a password reset', 'forget-password', '/auth/email-otp/reset-password', { password: 'another-horse-battery' }],
      ['verifying the email', 'email-verification', '/auth/email-otp/verify-email', {}],
      ['a check first', 'sign-in', '/auth/email-otp/check-verification-otp', { type: 'sign-in' }],
    ])('the right code for %s is a wrong one while the account is inactive', async (_name, type, path, body) => {
      await setActive(false)
      code(type)
      const res = await send('POST', path, { json: { email: USER, otp: '123456', ...body } })
      expect([res.status, await res.json()]).toEqual([400, expect.objectContaining({ code: 'INVALID_OTP' })])
      expect(db.raw.prepare('SELECT email_verified AS v FROM auth_user WHERE email = ?').get(USER)).toEqual({ v: 0 })
      await setActive(true)
      expect(await passwordSignIn()).toBe(200)
    })

    it.each([['plain', 'link-token'], ['hashed', 'hash']])('a link does not cost a deactivated user their password, its token stored %s', async (how, stored) => {
      if (how === 'hashed') {
        app = createSonicJSApp({ auth: { extendBetterAuth: (o: any) => ({ ...o, plugins: [magicLink({ sendMagicLink: async () => {}, storeToken: { type: 'custom-hasher', hash: async () => 'hash' } })] }) } } as never)
      }
      await setActive(false)
      link(stored)
      expect(cookies(await useLink())).toBe('')
      await setActive(true)
      expect(await passwordSignIn()).toBe(200)
      link(stored)
      expect((await useLink()).status).toBe(200)
    })

    it('requested before an invitation was accepted do not work afterwards', async () => {
      invite()
      link('link-token', 'invitee@sonic.test')
      code('sign-in', 'invitee@sonic.test')
      expect((await acceptInvitation()).headers.get('location')).toBe('/admin/content')
      expect(pending()).toBe(0)
    })

    it('a deactivated user can be deleted through Better Auth', async () => {
      const { createAuth } = await import('../../auth/config')
      await setActive(false)
      const id = idOf(USER)
      await (await createAuth(env, undefined, ORIGIN).$context).internalAdapter.deleteUser(id)
      expect(db.raw.prepare('SELECT (SELECT COUNT(*) FROM auth_user WHERE id = ?) + (SELECT COUNT(*) FROM auth_account WHERE user_id = ?) AS n').get(id, id)).toEqual({ n: 0 })
    })

    it("Better Auth's own reset link, if an app uses it, does not work for a deactivated user", async () => {
      const sent: string[] = []
      app = createSonicJSApp({ auth: { extendBetterAuth: (o: any) => ({
        ...o,
        advanced: { ...o.advanced, skipTrailingSlashes: true },
        emailAndPassword: { ...o.emailAndPassword, sendResetPassword: async ({ token }: { token: string }) => void sent.push(token) },
      }) } } as never)
      const reset = async () => {
        const asked = await send('POST', '/auth/request-password-reset/', { json: { email: USER } })
        const used = await send('POST', '/auth/reset-password/', { json: { token: sent.at(-1), newPassword: 'another-horse-battery' } })
        return [asked.status, await asked.text(), used.status]
      }
      await setActive(false)
      const [status, text, used] = await reset()
      expect(used).toBe(400)
      await setActive(true)
      expect(await passwordSignIn()).toBe(200)
      expect(await reset()).toEqual([status, text, 200])
      expect(sent).toHaveLength(2)
    })

    it('a deactivated user cannot add another login', async () => {
      const { createAuth } = await import('../../auth/config')
      const { internalAdapter } = await createAuth(env, undefined, ORIGIN).$context
      const add = () => internalAdapter.linkAccount({ userId: idOf(USER), providerId: 'google', accountId: 'g' })
      await setActive(false)
      await expect(add()).rejects.toThrow('Account is deactivated')
      await setActive(true)
      expect(await add()).toMatchObject({ providerId: 'google' })
    })

    it('the right code is a wrong one for an inactive account whose email is written with a letter only JavaScript lowercases', async () => {
      db.raw.prepare(`UPDATE auth_user SET email = 'kevin@sonic.test', is_active = 0 WHERE email = ?`).run(USER)
      code('sign-in', 'kevin@sonic.test')
      const res = await useCode('\u212Aevin@sonic.test')
      expect([res.status, await res.json()]).toEqual([400, expect.objectContaining({ code: 'INVALID_OTP' })])
    })

    const formats: [string, () => { type?: string; body: BodyInit }][] = [
      ['a form', () => ({ body: new URLSearchParams({ email: USER, otp: '123456' }) })],
      ['a multipart form', () => ({
        type: 'multipart/form-data; boundary="my-own"',
        body: ['email', USER, 'otp', '123456'].reduce((text, part, i) => text + (i % 2 ? `\r\n\r\n${part}\r\n` : `--my-own\r\nContent-Disposition: form-data; name="${part}"`), '') + '--my-own--\r\n',
      })],
      ['plain text', () => ({ type: 'text/plain', body: JSON.stringify({ email: USER, otp: '123456' }) })],
      ['JSON', () => ({ type: 'application/json', body: JSON.stringify({ email: USER, otp: '000000' }) })],
    ]
    const post = ({ type, body }: { type?: string; body: BodyInit }) =>
      new Request(`${ORIGIN}/auth/sign-in/email-otp`, { method: 'POST', headers: { Origin: ORIGIN, ...(type ? { 'Content-Type': type } : {}) }, body })

    it.each(formats)('sent as %s, are answered the same for an inactive account', async (name, format) => {
      const answer = async () => {
        const res = await app.fetch(post(format()), env, { waitUntil: () => {}, passThroughOnException: () => {} } as never)
        return [res.status, await res.text()]
      }
      code('sign-in')
      const active = await answer()
      expect(active[0]).toBe(name === 'JSON' ? 400 : 415)
      await setActive(false)
      code('sign-in')
      expect(await answer()).toEqual(active)
    })

    it.each(formats)('sent as %s, are replaced for an inactive account and stay readable, for apps that allow it', async (_name, format) => {
      const { withoutInactiveCode } = await import('../../auth/account-status')
      const { readBody } = await import('../../auth/passwordless-second-factor-guard')
      const { Hono } = await import('hono')
      await setActive(false)
      const seen: unknown[] = []
      const read = new Hono().post('*', async (c) => { seen.push(await readBody(c as never)); return c.text('') })
      await new Hono().post('*', async (c) => read.fetch(await withoutInactiveCode(c as never))).fetch(post(format()), env)
      expect(seen).toEqual([{ email: USER, otp: expect.stringMatching(/^[0-9a-f-]{36}$/) }])
    })

    it('do not create the account again once its invitation is cancelled', async () => {
      invite()
      link('link-token', 'invitee@sonic.test')
      code('sign-in', 'invitee@sonic.test')
      expect((await send('DELETE', '/admin/cancel-invitation/invitee', { cookie: admin })).status).toBe(200)
      expect(pending()).toBe(0)
    })

    it('a wrong code is a wrong code when the app stores them encrypted', async () => {
      app = createSonicJSApp({ auth: { extendBetterAuth: (o: any) => ({ ...o, plugins: [emailOTP({ sendVerificationOTP: async () => {}, storeOTP: 'encrypted' })] }) } } as never)
      const answer = async () => {
        await send('POST', '/auth/email-otp/send-verification-otp', { json: { email: USER, type: 'sign-in' } })
        const res = await send('POST', '/auth/sign-in/email-otp', { json: { email: USER, otp: '000000' } })
        return [res.status, await res.text()]
      }
      const active = await answer()
      await setActive(false)
      expect(await answer()).toEqual(active)
    })

    it.each([['deactivated', false], ['reactivated', true]])('sent to the old address are cancelled when a user is %s and gets a new one', async (_name, activate) => {
      if (activate) db.raw.prepare('UPDATE auth_user SET is_active = 0 WHERE email = ?').run(USER)
      link()
      code('sign-in')
      const form = { email: 'new@sonic.test', role: 'role-admin', ...(activate ? { is_active: '1' } : {}) }
      await send('PUT', `/admin/users/${idOf(USER)}`, { cookie: admin, form })
      expect(db.raw.prepare('SELECT is_active AS a FROM auth_user WHERE email = ?').get('new@sonic.test')).toEqual({ a: activate ? 1 : 0 })
      expect(pending()).toBe(0)
    })

    it('from the OTP plugin are answered as for an active account, but do not work', async () => {
      db.raw.exec(`CREATE TABLE IF NOT EXISTS otp_codes (id TEXT PRIMARY KEY, user_email TEXT, code TEXT, expires_at INTEGER, used INTEGER,
        used_at INTEGER, ip_address TEXT, user_agent TEXT, attempts INTEGER, created_at INTEGER)`)
      await setActive(false)
      const ask = async (email: string) => {
        const res = await send('POST', '/auth/otp/request', { json: { email } })
        return [res.status, await res.text()]
      }
      env.ENVIRONMENT = 'production' // in development the answer holds the code
      const all = async (email: string) => [await ask(email), await ask(email), await ask(email), await ask(email), await ask(email), await ask(email)]
      expect(await all(USER)).toEqual(await all(ADMIN))
      const { code } = db.raw.prepare('SELECT code FROM otp_codes WHERE user_email = ? LIMIT 1').get(USER) as { code: string }
      expect((await send('POST', '/auth/otp/verify', { json: { email: USER, code } })).status).toBe(403)
    })

    it('include a sign-in that waits for its second factor', async () => {
      store('2fa-challenge', idOf(USER))
      store('2fa-other', idOf(ADMIN))
      await setActive(false)
      expect(db.raw.prepare('SELECT identifier FROM auth_verification').all()).toEqual([{ identifier: '2fa-other' }])
    })

    it.each([['before', 401], ['after', 200]])('from the OTP plugin, created %s the reactivation: %i', async (when, status) => {
      db.raw.exec(`CREATE TABLE IF NOT EXISTS otp_codes (id TEXT PRIMARY KEY, user_email TEXT, code TEXT, expires_at INTEGER, used INTEGER,
        used_at INTEGER, ip_address TEXT, user_agent TEXT, attempts INTEGER, created_at INTEGER)`)
      const add = () => db.raw.prepare(`INSERT INTO otp_codes VALUES ('c', ?, '123456', ?, 0, NULL, '', '', 0, ?)`).run(USER, Date.now() + 600_000, Date.now())
      if (when === 'before') add()
      await setActive(false)
      await setActive(true)
      if (when === 'after') add()
      expect((await send('POST', '/auth/otp/verify', { json: { email: USER, code: '123456' } })).status).toBe(status)
    })

    it('are kept when an account that is already active is activated', async () => {
      link()
      await setActive(true)
      await send('PUT', `/admin/users/${idOf(USER)}`, { cookie: admin, form: { email: USER, role: 'role-admin', is_active: '1' } })
      expect((await useLink()).status).toBe(200)
    })

    it('are asked for as usual by a deactivated user, and using one does not cost them their password', async () => {
      await setActive(false)
      for (const [path, body, answer] of [
        ['/auth/sign-in/magic-link', { email: USER }, { status: true }],
        ['/auth/email-otp/send-verification-otp', { email: USER.toUpperCase(), type: 'sign-in' }, { success: true }],
        ['/auth/email-otp/send-verification-otp', { email: USER, type: 'forget-password' }, { success: true }],
        ['/auth/email-otp/send-verification-otp', { email: USER, type: 'email-verification' }, { success: true }],
        ['/auth/email-otp/request-password-reset', { email: USER }, { success: true }],
        ['/auth/forget-password/email-otp', { email: USER }, { success: true }],
      ] as const) {
        const res = await send('POST', path, { json: body })
        expect([path, res.status, await res.json()]).toEqual([path, 200, answer])
      }
      db.raw.prepare('DELETE FROM auth_verification').run()
      code('sign-in')
      expect((await useCode()).status).toBe(400)
      code('forget-password')
      expect((await resetByCode()).status).toBe(400)
      code('email-verification')
      expect((await send('POST', '/auth/email-otp/verify-email', { json: { email: USER, otp: '123456' } })).status).toBe(400)
      expect(db.raw.prepare('SELECT email_verified AS v FROM auth_user WHERE email = ?').get(USER)).toEqual({ v: 0 })
      await setActive(true)
      expect(await passwordSignIn()).toBe(200)
    })
  })

  it('a permanent delete that the database refuses changes nothing', async () => {
    const open = cookies(await signIn(USER))
    const id = idOf(USER)
    db.raw.prepare(`INSERT INTO auth_api_tokens (id, name, token, user_id, permissions, created_at) VALUES ('t', 't', 't', ?, '[]', 0)`).run(id)
    db.raw.pragma('foreign_keys = ON')
    const remove = async () => (await send('DELETE', `/admin/users/${id}`, { cookie: admin, json: { hardDelete: true } })).status
    expect(await remove()).toBe(500)
    expect(await canReadUsers({ cookie: open })).toBe(true)
    db.raw.prepare('DELETE FROM auth_api_tokens').run()
    expect(await remove()).toBe(200)
    expect(await canReadUsers({ cookie: open })).toBe(false)
  })

  it.each([['invitation', 'invitee'], ['reset link', 'user']])('changing the email stops the %s sent to the old address', async (_name, who) => {
    invite()
    const id = who === 'invitee' ? 'invitee' : idOf(USER)
    db.raw.prepare(`UPDATE auth_user SET password_reset_token = 'reset' WHERE email = ?`).run(USER)
    const tokens = () => db.raw.prepare('SELECT COALESCE(invitation_token, password_reset_token) AS t FROM auth_user WHERE id = ?').get(id)
    const [old, active] = who === 'invitee' ? ['invitee@sonic.test', {}] : [USER, { is_active: '1' }]
    const save = (email: string) => send('PUT', `/admin/users/${id}`, { cookie: admin, form: { email, role: 'role-admin', ...active } })
    await save(old)
    expect(tokens()).not.toEqual({ t: null })
    await save('other@sonic.test')
    if (who === 'user') return expect(tokens()).toEqual({ t: null })
    expect((await acceptInvitation()).status).toBe(400)
    expect((await send('POST', '/admin/resend-invitation/invitee', { cookie: admin })).status).toBe(200)
  })

  it('a reset link stops when the user changes their email, or anyone changes the password', async () => {
    const { AuthManager } = await import('../../middleware/auth')
    const open = cookies(await signIn(USER))
    const start = async () => void db.raw.prepare(`UPDATE auth_user SET password_reset_token = 'reset', password_hash = ? WHERE id = ?`).run(await AuthManager.hashPassword(PASSWORD), id)
    const id = idOf(USER)
    const token = () => (db.raw.prepare('SELECT password_reset_token AS t FROM auth_user WHERE id = ?').get(id) as { t: string | null }).t
    const profile = (email: string) => send('PUT', '/admin/profile', { cookie: open, form: { first_name: 'A', last_name: 'B', email } })
    await start()
    await profile(USER)
    expect(token()).toBe('reset')
    await profile('other@sonic.test')
    expect(token()).toBeNull()
    await start()
    const form = { current_password: PASSWORD, new_password: 'my-own-password', confirm_password: 'my-own-password' }
    expect(await (await send('POST', '/admin/profile/password', { cookie: open, form })).text()).toContain('Password updated')
    expect(token()).toBeNull()
    await start()
    const edit = (extra: object) => send('PUT', `/admin/users/${id}`, { cookie: admin, form: { email: 'other@sonic.test', role: 'role-admin', is_active: '1', ...extra } })
    await edit({})
    expect(token()).toBe('reset')
    await edit({ new_password: 'set-by-the-admin', confirm_password: 'set-by-the-admin' })
    expect(token()).toBeNull()
  })

  it.each([
    ['opened a sign-in link', () => db.raw.prepare(`UPDATE auth_user SET email_verified = 1 WHERE id = 'invitee'`).run()],
    ['was given a password by an administrator', () => db.raw.prepare(`UPDATE auth_user SET password_hash = 'x' WHERE id = 'invitee'`).run()],
  ])('an invitee who %s can still be invited again once removed, by button or delete', async (_name, change) => {
    invite()
    change()
    const resend = async () => (await send('POST', '/admin/resend-invitation/invitee', { cookie: admin })).status
    await send('DELETE', '/admin/users/invitee', { cookie: admin, json: {} })
    expect(await resend()).toBe(200)
    await setActive(false, 'invitee')
    expect(await resend()).toBe(200)
  })

  it('a password change by the user does not replace the one an administrator set while deactivating them', async () => {
    const { AuthManager } = await import('../../middleware/auth')
    db.raw.prepare('UPDATE auth_user SET password_hash = ? WHERE email = ?').run(await AuthManager.hashPassword(PASSWORD), USER)
    const open = cookies(await signIn(USER))
    const { batch } = db
    db.batch = (async (statements: never) => {
      db.batch = batch
      db.raw.prepare(`UPDATE auth_user SET is_active = 0, password_hash = 'set by the admin' WHERE email = ?`).run(USER)
      return batch.call(db, statements)
    }) as never
    const form = { current_password: PASSWORD, new_password: 'my-own-password', confirm_password: 'my-own-password' }
    expect(await (await send('POST', '/admin/profile/password', { cookie: open, form })).text()).toContain('Failed to update password')
    expect(db.raw.prepare('SELECT password_hash AS h FROM auth_user WHERE email = ?').get(USER)).toEqual({ h: 'set by the admin' })
    db.raw.prepare('UPDATE auth_user SET is_active = 1 WHERE email = ?').run(USER)
    expect((await signIn(USER)).status).toBe(200)
  })

  it('a toggle request that does not say on or off changes nothing', async () => {
    await setActive(false)
    for (const body of [{ form: { active: 'false' } }, {}, { json: {} }, { json: { active: 'true' } }, { json: null }]) {
      expect((await send('POST', `/admin/users/${idOf(USER)}/toggle`, { cookie: admin, ...body })).status).toBe(400)
    }
    expect((await signIn(USER)).status).toBe(403)
  })

  it('a bearer token that does not say when it was issued is refused after a reactivation', async () => {
    const { sign } = await import('hono/jwt')
    const exp = Math.floor(Date.now() / 1000) + 3600
    const undated = await sign({ userId: idOf(USER), email: USER, role: 'admin', exp }, env.JWT_SECRET, 'HS256')
    expect(await canReadUsers({ bearer: undated })).toBe(true)
    await setActive(false)
    await setActive(true)
    expect(await canReadUsers({ bearer: undated })).toBe(false)
  })

  it('activating an account that is already active signs nobody out', async () => {
    const open = cookies(await signIn(USER))
    const token = await aMinuteAgo(() => bearerFor(USER))
    await setActive(true)
    await send('PUT', `/admin/users/${idOf(USER)}`, { cookie: admin, form: { email: USER, role: 'role-admin', is_active: '1' } })
    expect(await canReadUsers({ cookie: open })).toBe(true)
    expect(await canReadUsers({ bearer: token })).toBe(true)
  })

  it('works in a database without the new column, and reactivating adds it', async () => {
    const columns = () => db.raw.prepare(`PRAGMA table_info('auth_user')`).all().map((r: any) => r.name)
    expect(columns()).not.toContain('access_valid_after')
    const old = cookies(await signIn(USER))
    expect(await canReadUsers({ cookie: old })).toBe(true)
    await setActive(false)
    expect(await canReadUsers({ cookie: old })).toBe(false)
    await setActive(true)
    expect(await canReadUsers({ cookie: old })).toBe(false)
    expect(db.raw.prepare('SELECT access_valid_after AS at FROM auth_user WHERE email = ?').get(USER)).toEqual({ at: expect.any(Number) })
  })

  describe('an edit form opened before the status changed', () => {
    const save = (id: string, was: '0' | '1', is: boolean) =>
      send('PUT', `/admin/users/${id}`, {
        cookie: admin,
        form: { email: id === 'invitee' ? 'invitee@sonic.test' : USER, role: 'role-admin', was_active: was, ...(is ? { is_active: '1' } : {}) },
      })

    it('does not lock out an invitee who accepted meanwhile', async () => {
      invite()
      await acceptInvitation()
      const kept = await (await save('invitee', '0', false)).text()
      expect(kept).toContain('was activated after you opened this page')
      // The page now shows the account as it is, so the next save can switch it off.
      expect(kept).toContain('name="was_active" value="1"')
      expect(kept).toContain('value="1" checked hx-swap-oob="true"')
      expect((await send('POST', '/auth/sign-in/email', { json: { email: 'invitee@sonic.test', password: PASSWORD } })).status).toBe(200)
    })

    it('does not switch a deactivated user back on', async () => {
      const page = await (await send('GET', `/admin/users/${idOf(USER)}/edit`, { cookie: admin })).text()
      expect(page).toContain('name="was_active" value="1"')
      await setActive(false)
      expect(await (await save(idOf(USER), '1', true)).text()).toContain('was deactivated after you opened this page')
      expect((await signIn(USER)).status).toBe(403)
    })

    it('still changes the status when the admin changed the box, twice from the same page', async () => {
      const off = await (await save(idOf(USER), '1', false)).text()
      expect(off).toContain('name="was_active" value="0" hx-swap-oob="true"')
      expect(off).toContain('id="is_active" name="is_active" value="1"  hx-swap-oob="true"')
      expect((await signIn(USER)).status).toBe(403)
      expect(await (await save(idOf(USER), '0', true)).text()).toContain('User updated successfully!')
      expect((await signIn(USER)).status).toBe(200)
    })
  })

  it('an invitee an administrator activated meanwhile is told so, not sent to the admin page', async () => {
    invite()
    const { batch } = db
    db.batch = (async (statements: never) => {
      db.batch = batch
      await setActive(true, 'invitee')
      return batch.call(db, statements)
    }) as never
    const res = await acceptInvitation()
    expect(res.status).toBe(409)
    expect(await res.text()).toContain('already activated')
  })

  it('an invitee is signed in with the role they have when they finish', async () => {
    invite()
    db.raw.prepare(`UPDATE auth_user SET role = 'admin' WHERE id = 'invitee'`).run()
    const { batch } = db
    db.batch = (async (statements: never) => {
      db.batch = batch
      db.raw.prepare(`UPDATE auth_user SET role = 'viewer' WHERE id = 'invitee'`).run()
      return batch.call(db, statements)
    }) as never
    const jwt = (await acceptInvitation()).headers.getSetCookie().find((c) => c.startsWith('auth_token='))!.split(/[=;]/)[1]!
    expect(await AuthManager.verifyToken(jwt, env.JWT_SECRET)).toMatchObject({ role: 'viewer' })
  })

  it('cancelling an invitation does not delete one that was resent meanwhile', async () => {
    invite()
    const { prepare } = db
    db.prepare = ((sql: string) => {
      if (sql.startsWith('DELETE FROM auth_user')) db.raw.prepare(`UPDATE auth_user SET invitation_token = 'newer' WHERE id = 'invitee'`).run()
      return prepare.call(db, sql)
    }) as never
    expect((await send('DELETE', '/admin/cancel-invitation/invitee', { cookie: admin })).status).toBe(404)
    expect(db.raw.prepare(`SELECT invitation_token FROM auth_user WHERE id = 'invitee'`).get()).toEqual({ invitation_token: 'newer' })
  })

  it('a removed invitee can be invited again, someone who had an account cannot', async () => {
    invite()
    await send('DELETE', '/admin/users/invitee', { cookie: admin, json: {} })
    const resend = (id: string) => send('POST', `/admin/resend-invitation/${id}`, { cookie: admin })
    const again = await resend('invitee')
    expect(again.status).toBe(200)
    const token = new URL(((await again.json()) as { invitation_link: string }).invitation_link).searchParams.get('token')!
    const accepted = await send('POST', '/auth/accept-invitation', { form: { token, password: PASSWORD, confirm_password: PASSWORD } })
    expect(accepted.headers.get('location')).toBe('/admin/content')
    for (const id of ['invitee', idOf(USER)]) {
      await setActive(false, id)
      expect((await resend(id)).status).toBe(404)
    }
  })

  it('an invitee who used the account while they were being invited again is not', async () => {
    invite()
    await send('DELETE', '/admin/users/invitee', { cookie: admin, json: {} })
    const { prepare } = db
    db.prepare = ((sql: string) => {
      if (/UPDATE auth_user SET\s+invitation_token = \?/.test(sql)) db.raw.prepare(`UPDATE auth_user SET invitation_token = NULL WHERE id = 'invitee'`).run()
      return prepare.call(db, sql)
    }) as never
    expect((await send('POST', '/admin/resend-invitation/invitee', { cookie: admin })).status).toBe(404)
    expect(db.raw.prepare(`SELECT invitation_token AS t FROM auth_user WHERE id = 'invitee'`).get()).toEqual({ t: null })
  })

  it.each([
    ['was activated by an administrator', () => setActive(true, 'invitee')],
    ['signed in with a link', async () => void db.raw.prepare(`UPDATE auth_user SET is_active = 1, email_verified = 1, invitation_token = NULL WHERE id = 'invitee'`).run()],
    ['signed in with another provider', async () => {
      db.raw.prepare(`UPDATE auth_user SET is_active = 1, invitation_token = NULL WHERE id = 'invitee'`).run()
      db.raw.prepare(`INSERT INTO auth_account (id, user_id, account_id, provider_id, created_at, updated_at) VALUES ('g', 'invitee', 'g', 'google', 0, 0)`).run()
    }],
  ])('an invitee who %s cannot be invited again once deactivated', async (_name, use) => {
    invite()
    await use()
    await setActive(false, 'invitee')
    expect((await send('POST', '/admin/resend-invitation/invitee', { cookie: admin })).status).toBe(404)
  })

  it('an admin cannot deactivate their own account from the edit form', async () => {
    const res = await send('PUT', `/admin/users/${idOf(ADMIN)}`, { cookie: admin, form: { email: ADMIN, role: 'role-admin' } })
    expect(await res.text()).toContain('You cannot deactivate your own account')
    expect(await canReadUsers({ cookie: admin })).toBe(true)
  })
})

describe('a deactivated account', () => {
  it('cannot sign in and gets no cookie', async () => {
    deactivateInDb()
    // Better Auth's social sign-in only shows its error page when the error has a code.
    expect(await (await signIn(USER)).json()).toMatchObject({ code: 'ACCOUNT_DEACTIVATED' })
    for (const res of [
      await signIn(USER),
      await send('POST', '/auth/login', { json: { email: USER, password: PASSWORD } }),
      await send('POST', '/auth/login/form', { form: { email: USER, password: PASSWORD } }),
    ]) {
      expect(res.status, await res.clone().text()).not.toBe(500)
      expect(cookies(res)).toBe('')
      expect(res.headers.get('set-cookie') ?? '').not.toContain('auth_token=')
    }
  })

  it("cannot sign in when the app sets its own databaseHooks", async () => {
    app = createSonicJSApp({ auth: { extendBetterAuth: (o: any) => ({ ...o, databaseHooks: {}, plugins: [] }) } } as never)
    expect((await signIn(USER)).status).toBe(200)
    deactivateInDb()
    expect((await signIn(USER)).status).toBe(403)
  })

  it('cannot use a bearer token issued earlier', async () => {
    const { token } = (await (await send('POST', '/auth/login', { json: { email: USER, password: PASSWORD } })).json()) as { token: string }
    expect(await canReadUsers({ bearer: token })).toBe(true)
    deactivateInDb()
    expect(await canReadUsers({ bearer: token })).toBe(false)
  })

  it('cannot use AuthManager.verifyAuthRequest in a custom route', async () => {
    const { token } = (await (await send('POST', '/auth/login', { json: { email: USER, password: PASSWORD } })).json()) as { token: string }
    const verify = () =>
      AuthManager.verifyAuthRequest({ env, req: { header: (n: string) => (n === 'Authorization' ? `Bearer ${token}` : undefined) } } as never)
    expect((await verify())?.email).toBe(USER)
    deactivateInDb()
    expect(await verify()).toBeNull()
  })

  it('a session or token is refused while D1 is failing, and works again afterwards', async () => {
    const { token } = (await (await send('POST', '/auth/login', { json: { email: USER, password: PASSWORD } })).json()) as { token: string }
    const checks = async () => [
      await canReadUsers({ cookie: admin }),
      await canReadUsers({ bearer: token }),
      (await AuthManager.verifyAuthRequest({ env, req: { header: () => `Bearer ${token}` } } as never)) !== null,
    ]
    const { prepare } = db
    db.prepare = ((sql: string) => {
      if (sql.startsWith('SELECT is_active, access_valid_after')) throw new Error('D1_ERROR: overloaded')
      return prepare.call(db, sql)
    }) as never
    expect(await checks()).toEqual([false, false, false])
    db.prepare = prepare
    expect(await checks()).toEqual([true, true, true])
  })

  describe("Better Auth's own endpoints, which read the session themselves", () => {
    const failD1Check = () => {
      const { prepare } = db
      db.prepare = ((sql: string) => {
        if (sql.startsWith('SELECT is_active, access_valid_after')) throw new Error('D1_ERROR: overloaded')
        return prepare.call(db, sql)
      }) as never
      return () => void (db.prepare = prepare)
    }
    const session = async (cookie: string) => (await send('GET', '/auth/get-session', { cookie })).json().catch(() => null)
    const rename = (cookie: string) => send('POST', '/auth/update-user', { cookie, json: { name: 'Changed' } })

    it('refuse a deactivated user when their session cannot be deleted from KV', async () => {
      const open = cookies(await signIn(USER))
      expect(await session(open)).toMatchObject({ user: { email: USER } })
      env.CACHE_KV.put = env.CACHE_KV.delete = async () => { throw new Error('KV down') }
      deactivateInDb()
      expect(await session(open)).toBeNull()
      expect((await rename(open)).status).toBe(401)
    })

    it('refuse a session whose lookup fails while it is being refreshed', async () => {
      const open = cookies(await signIn(USER))
      const token = tokenOf(open)
      const stored = JSON.parse(await env.CACHE_KV.get(token))
      stored.session.expiresAt = new Date(Date.now() + 5 * 24 * 60 * 60 * 1000) // two days old, so due for a refresh
      await env.CACHE_KV.put(token, JSON.stringify(stored))
      env.CACHE_KV.put = env.CACHE_KV.delete = async () => { throw new Error('KV down') }
      deactivateInDb()
      const res = await send('GET', '/auth/get-session?disableRefresh=true', { cookie: open })
      expect(await res.json().catch(() => null)).toBeNull()
    })

    it('refuse a session while the account cannot be checked, and accept it afterwards', async () => {
      const open = cookies(await signIn(USER))
      const restore = failD1Check()
      expect(await session(open)).toBeNull()
      expect((await rename(open)).status).toBe(401)
      restore()
      expect((await rename(open)).status).toBe(200)
    })

    it('still sign out while the account cannot be checked', async () => {
      const open = cookies(await signIn(USER))
      const restore = failD1Check()
      expect((await send('POST', '/auth/sign-out', { cookie: open, json: {} })).status).toBe(200)
      restore()
      expect(await session(open)).toBeNull()
    })
  })

  it('loses an open session at its next request, on Better Auth endpoints too', async () => {
    const open = cookies(await signIn(USER))
    deactivateInDb()
    const session = await send('GET', '/auth/get-session?disableRefresh=true', { cookie: open })
    expect(await session.json().catch(() => null)).toBeNull()
    expect(await canReadUsers({ cookie: open })).toBe(false)
    expect(await canReadUsers({ cookie: admin })).toBe(true)
  })

  it.each([
    ['KV writes fail', () => { env.CACHE_KV.put = env.CACHE_KV.delete = async () => { throw new Error('KV down') } }],
    ['there is no KV binding', () => { delete env.CACHE_KV }],
    [
      'the app stores sessions in D1',
      () => {
        app = createSonicJSApp({ auth: { extendBetterAuth: (o: any) => ({ ...o, session: { ...o.session, storeSessionInDatabase: true } }) } } as never)
      },
    ],
  ])('loses an open session when %s', async (name, setUp) => {
    if (name !== 'KV writes fail') setUp()
    const open = cookies(await send('POST', '/auth/sign-in/email', { json: { email: USER, password: PASSWORD } }))
    expect(await canReadUsers({ cookie: open })).toBe(true)
    if (name === 'KV writes fail') setUp()
    deactivateInDb()
    expect(await canReadUsers({ cookie: open })).toBe(false)
  })
})

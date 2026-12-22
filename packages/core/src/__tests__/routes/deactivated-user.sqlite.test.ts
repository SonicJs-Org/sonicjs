/** Deactivating or deleting a user ends their access: sessions, sign-in and bearer tokens, through the whole app. */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { createSonicJSApp } from '../../app'
import { AuthManager } from '../../middleware/auth'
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

  it('the edit form ends sessions even when saving the new password fails', async () => {
    const old = cookies(await signIn(USER))
    const { batch } = db
    db.batch = (async () => { throw new Error('D1 down') }) as never
    const form = { email: USER, role: 'role-admin', new_password: 'another-battery-staple', confirm_password: 'another-battery-staple' }
    await send('PUT', `/admin/users/${idOf(USER)}`, { cookie: admin, form })
    db.batch = batch
    expect(db.raw.prepare('SELECT is_active FROM auth_user WHERE email = ?').get(USER)).toEqual({ is_active: 0 })
    db.raw.prepare('UPDATE auth_user SET is_active = 1 WHERE email = ?').run(USER)
    expect(await canReadUsers({ cookie: old })).toBe(false)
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
      if (sql.startsWith('SELECT is_active FROM auth_user')) throw new Error('D1_ERROR: overloaded')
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
        if (sql.startsWith('SELECT is_active FROM auth_user')) throw new Error('D1_ERROR: overloaded')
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
      const token = decodeURIComponent(open.split('=')[1]!).split('.')[0]!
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

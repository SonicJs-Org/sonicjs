import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { emailOTP } from 'better-auth/plugins/email-otp'
import { createSonicJSApp } from '../../app'
import { createAuth } from '../../auth/config'
import { createTestD1 } from '../utils/d1-sqlite'

let mails: string[]
const EMAIL = 'someone@sonic.test'
const SEND = '/auth/email-otp/send-verification-otp'
let db: ReturnType<typeof createTestD1>
let kv: Map<string, string>
let ip = 0

beforeEach(() => {
  db = createTestD1()
  db.raw.prepare(`INSERT INTO auth_user (id, email, first_name, last_name, role, is_active, created_at, updated_at) VALUES ('u', ?, 'Some', 'One', 'viewer', 1, 0, 0)`).run(EMAIL)
  kv = new Map()
  app = plain
  mails = []
  db.raw.exec("CREATE TABLE IF NOT EXISTS plugins (id TEXT PRIMARY KEY, settings TEXT)")
  db.raw.prepare("INSERT OR REPLACE INTO plugins (id, settings) VALUES ('email', ?)").run(JSON.stringify({ apiKey: 'k', fromEmail: 'cms@sonic.test' }))
  vi.stubGlobal('fetch', async (url: string, init: { body: string }) => { if (String(url).includes('resend')) mails.push(JSON.parse(init.body).html); return new Response('{}') })
})
afterEach(() => vi.unstubAllGlobals())

const plain = createSonicJSApp()
let app = plain
const CACHE_KV = {
  get: async (key: string, type?: unknown) => { const v = kv.get(key) ?? null; return v && type === 'json' ? JSON.parse(v) : v },
  put: async (key: string, value: string) => void kv.set(key, value),
  delete: async (key: string) => void kv.delete(key),
  list: async () => ({ keys: [], list_complete: true }),
}
const env = () => ({ DB: db, CACHE_KV, JWT_SECRET: 'test-secret-at-least-32-characters-long', BETTER_AUTH_SECRET: 'test-secret-at-least-32-characters-long', ENVIRONMENT: 'development' })
// A new IP address each time, unless given: the limit per IP address has its own test.
const post = async (path: string, json: object, from = `192.0.2.${++ip % 250}`, contentType = 'application/json', cookie = '') => {
  return app.fetch(new Request(`http://localhost${path}`, { method: 'POST', headers: { 'Content-Type': contentType, Origin: 'http://localhost', 'cf-connecting-ip': from, Cookie: cookie }, body: JSON.stringify(json) }), env() as never, { waitUntil() {}, passThroughOnException() {} } as never)
}
const send = async (email = EMAIL, type = 'sign-in', path = SEND) => {
  await new Promise((resolve) => setTimeout(resolve, 2)) // Better Auth takes the newest code, by the millisecond
  return (await post(path, { email, type })).status
}
const lastCode = () => />(\d{6})</.exec(mails.at(-1)!)![1]!

const TWO_FACTOR_USER = `INSERT INTO auth_user (id, email, first_name, last_name, role, is_active, two_factor_enabled, created_at, updated_at) VALUES ('two', 'two@sonic.test', 'T', 'F', 'viewer', 1, 1, 0, 0);
      INSERT INTO auth_two_factor (id, user_id, secret, backup_codes, verified, created_at, updated_at) VALUES ('t', 'two', 's', 'b', 1, 0, 0)`
const answers = async (email: string, path = SEND) => {
  const seen: string[] = []
  for (let i = 0; i < 6; i++) { const r = await post(path, { email, type: 'sign-in' }); seen.push(`${r.status} ${await r.text()}`) }
  return seen
}

describe("Better Auth's emailed codes", () => {
  it('a new code no longer brings new guesses without end', async () => {
    for (let i = 0; i < 5; i++) expect(await send()).toBe(200)
    const code = lastCode()
    expect(await send()).toBe(429)
    expect(mails).toHaveLength(5)
    const wrong = code === '000000' ? '000001' : '000000'
    for (let i = 0; i < 3; i++) expect((await post('/auth/sign-in/email-otp', { email: EMAIL, otp: wrong })).status).toBe(400)
    expect((await post('/auth/sign-in/email-otp', { email: EMAIL, otp: code })).status).not.toBe(200)
  })

  it('a code still signs in, also at the limit', async () => {
    for (let i = 0; i < 5; i++) await send()
    expect((await post('/auth/sign-in/email-otp', { email: EMAIL, otp: lastCode() })).status).toBe(200)
  })

  it.each([
    ['sign-in', SEND, 'sign-in'],
    ['reset', SEND, 'forget-password'],
    ['reset (its own route)', '/auth/email-otp/request-password-reset', ''],
    ['reset (the old route)', '/auth/forget-password/email-otp', ''],
    ['verification', SEND, 'email-verification'],
  ])('limits %s codes, however the address is written, and leaves the other kinds', async (_name, path, type) => {
    for (let i = 0; i < 5; i++) expect(await send(i % 2 ? EMAIL.toUpperCase() : EMAIL, type, path)).toBe(200)
    expect(await send(EMAIL, type, path)).toBe(429)
    expect(await send(EMAIL, type === 'sign-in' ? 'forget-password' : 'sign-in')).toBe(200)
    expect(await send('other@sonic.test', type, path)).toBe(200)
  })

  it('a parameter in the content type does not get past the limit', async () => {
    const odd = 'application/json; x=multipart/form-data'
    for (let i = 0; i < 5; i++) expect((await post(SEND, { email: EMAIL, type: 'sign-in' }, undefined, odd)).status).toBe(200)
    expect((await post(SEND, { email: EMAIL, type: 'sign-in' }, undefined, odd)).status).toBe(429)
  })

  it('a refused request leaves the last code working, and a wrong guess is not counted as a code', async () => {
    const guess = async (otp: string) => (await post('/auth/sign-in/email-otp', { email: EMAIL, otp })).status
    await send()
    for (let i = 0; i < 2; i++) expect(await guess(lastCode() === '000000' ? '000001' : '000000')).toBe(400)
    for (let i = 0; i < 4; i++) expect(await send()).toBe(200)
    expect(await send()).toBe(429)
    expect(await guess(lastCode())).toBe(200)
  })

  const extended = (extend: (o: any) => object) => createSonicJSApp({ auth: { extendBetterAuth: (o: any) => ({ ...o, ...extend(o) }) } } as never)
  const withEmailOTP = (options: object) => (o: any) => ({
    plugins: [...o.plugins.filter((p: any) => p.id !== 'email-otp'), emailOTP({ sendVerificationOTP: async ({ otp }) => void mails.push(`>${otp}<`), ...options })],
  })

  it.each([
    ['trailing slashes', (_o: any) => ({ advanced: { skipTrailingSlashes: true } }), `${SEND}/`],
    ['reused codes', withEmailOTP({ resendStrategy: 'reuse' }), SEND],
    ['reused codes stored hashed', (o: any) => ({ ...withEmailOTP({ resendStrategy: 'reuse', storeOTP: 'plain' })(o), verification: { ...o.verification, storeIdentifier: 'hashed' } }), SEND],
    ['both', (o: any) => ({ ...withEmailOTP({ resendStrategy: 'reuse' })(o), advanced: { skipTrailingSlashes: true } }), `${SEND}/`],
  ])('also when an app turns on %s, with a second factor or not', async (_name, extend, path) => {
    app = extended(extend)
    db.raw.exec(TWO_FACTOR_USER)
    const known = await answers(EMAIL, path)
    expect(known.map((a) => a.slice(0, 3))).toEqual(['200', '200', '200', '200', '200', '429'])
    expect(await answers('nobody@sonic.test', path)).toEqual(known)
    expect(await answers('two@sonic.test', path)).toEqual(known)
  })

  it('counts codes sent by signing up again', async () => {
    app = extended((o) => ({ ...withEmailOTP({ sendVerificationOnSignUp: true })(o), emailAndPassword: { ...o.emailAndPassword, requireEmailVerification: true } }))
    const signUp = () => post('/auth/sign-up/email', { email: 'new@sonic.test', password: 'Sign-Up-Pass-1!', name: 'New' })
    const statuses = []
    for (let i = 0; i < 6; i++) statuses.push((await signUp()).status)
    expect(statuses).toEqual([200, 200, 200, 200, 200, 429])
    expect(mails).toHaveLength(5)
  })

  it.each([
    ['hashed', 'hashed', {}],
    ["in the app's own way", { hash: async (id: string) => `own-${[...id].reverse().join('')}` }, {}],
    ['hashed, and codes are reused', 'hashed', { resendStrategy: 'reuse', overrideDefaultEmailVerification: true }],
  ])('sent and sign-up codes share one count when identifiers are stored %s, and no address is stored', async (_name, storeIdentifier, options) => {
    app = extended((o) => ({
      ...withEmailOTP({ sendVerificationOnSignUp: true, ...options })(o),
      emailAndPassword: { ...o.emailAndPassword, requireEmailVerification: true },
      emailVerification: { ...o.emailVerification, sendOnSignUp: true },
      verification: { ...o.verification, storeIdentifier },
    }))
    const signUp = async () => (await post('/auth/sign-up/email', { email: 'New@sonic.test', password: 'Sign-Up-Pass-1!', name: 'New' })).status
    expect(await signUp()).toBe(200)
    if ('resendStrategy' in options) expect((await post('/auth/send-verification-email', { email: 'new@sonic.test' })).status).toBe(200)
    else expect(await signUp()).toBe(200)
    expect(mails).toHaveLength(2)
    for (let i = 0; i < 3; i++) expect(await send('new@sonic.test', 'email-verification')).toBe(200)
    expect(await send('new@sonic.test', 'email-verification')).toBe(429)
    expect(db.raw.prepare("SELECT identifier FROM auth_verification WHERE identifier LIKE '%sonic.test%'").all()).toEqual([])
  })

  it('a wrong code during an email change is not counted, and the right one still works', async () => {
    app = extended((o) => ({ ...withEmailOTP({ changeEmail: { enabled: true, verifyCurrentEmail: true } })(o), user: { ...o.user, changeEmail: { enabled: true } } }))
    await send()
    const cookie = (await post('/auth/sign-in/email-otp', { email: EMAIL, otp: lastCode() })).headers.getSetCookie().map((c) => c.split(';')[0]).join('; ')
    for (let i = 0; i < 5; i++) await send(EMAIL, 'email-verification')
    const change = async (otp: string) => (await post('/auth/email-otp/request-email-change', { newEmail: 'moved@sonic.test', otp }, undefined, undefined, cookie)).status
    const right = lastCode()
    expect(await change(right === '000000' ? '000001' : '000000')).toBe(400)
    expect(await change(right)).toBe(200)
  })

  it('checking a code does not count, and storing one again after KV failed counts once', async () => {
    await send()
    const check = async (otp: string) => (await post('/auth/email-otp/check-verification-otp', { email: EMAIL, type: 'sign-in', otp })).status
    for (let i = 0; i < 5; i++) expect(await check(lastCode())).toBe(200)
    const { put } = CACHE_KV
    for (let i = 0; i < 4; i++) {
      let failed = false
      CACHE_KV.put = async (key, value) => { if (!failed && key.includes('-otp-')) { failed = true; throw new Error('KV down') } return put(key, value) }
      expect(await send()).toBe(200)
      expect(failed).toBe(true)
    }
    CACHE_KV.put = put
    expect(await send()).toBe(429)
    expect((await post('/auth/sign-in/email-otp', { email: EMAIL, otp: lastCode() })).status).toBe(200)
  })

  it('a failing clean-up of old counts does not cost a code', async () => {
    const { prepare } = db
    db.prepare = ((sql: string) => {
      if (sql.includes("identifier >= 'sent:'")) throw new Error('D1 down')
      return prepare.call(db, sql)
    }) as never
    for (let i = 0; i < 5; i++) expect(await send()).toBe(200)
    db.prepare = prepare
    expect(db.raw.prepare("SELECT COUNT(*) AS n FROM auth_verification WHERE identifier LIKE 'sent:%'").get()).toEqual({ n: 5 })
    expect((await post('/auth/sign-in/email-otp', { email: EMAIL, otp: lastCode() })).status).toBe(200)
  })

  it.each(['/auth/email-otp/request-password-reset', '/auth/forget-password/email-otp'])('a made-up type does not get past the limit on %s', async (path) => {
    for (let i = 0; i < 5; i++) expect(await send(EMAIL, `made-up-${i}`, path)).toBe(200)
    expect(await send(EMAIL, 'another', path)).toBe(429)
  })

  it('all the ways to ask for a reset code share one count, apart from verification codes', async () => {
    for (const path of ['/auth/email-otp/request-password-reset', '/auth/forget-password/email-otp', SEND, SEND, SEND]) expect(await send(EMAIL, 'forget-password', path)).toBe(200)
    expect(await send(EMAIL, '', '/auth/email-otp/request-password-reset')).toBe(429)
    expect(await send(EMAIL, 'email-verification')).toBe(200)
  })

  it("a code made by the app's own code counts as its kind, also when it keeps one auth object", async () => {
    const { api } = createAuth(env() as never) as any
    const make = () => api.createVerificationOTP({ body: { email: EMAIL, type: 'sign-in' } })
    for (let i = 0; i < 5; i++) expect(await make()).toMatch(/^\d{6}$/)
    await expect(make()).rejects.toThrow('Too many requests')
    expect(await send()).toBe(429)
    expect(await send(EMAIL, 'email-verification')).toBe(200)
    db.raw.exec("UPDATE auth_verification SET expires_at = 0 WHERE identifier LIKE 'sent:%'")
    expect(await make()).toMatch(/^\d{6}$/)
  })

  it.each([
    ['/auth/sign-in/email-otp', 'sign-in', {}],
    ['/auth/email-otp/reset-password', 'forget-password', { password: 'New-Pass-123!' }],
  ])('three wrong guesses on %s still end a code when no more verification codes can be sent', async (path, type, more) => {
    for (let i = 0; i < 5; i++) await send(EMAIL, 'email-verification')
    await send(EMAIL, type)
    const seen: number[] = []
    for (let i = 0; i < 4; i++) seen.push((await post(path, { email: EMAIL, otp: 'wrong1', ...more })).status)
    expect(seen).toEqual([400, 400, 400, 403])
  })

  it('requests that are refused do not count', async () => {
    for (let i = 0; i < 6; i++) {
      expect((await post(SEND, { email: EMAIL })).status).toBe(400)
      expect((await post('/auth/email-otp/request-email-change', { newEmail: EMAIL })).status).toBe(401)
      expect(await send('not-an-email')).toBe(400)
    }
    expect(await send()).toBe(200)
  })

  it('also when an app stores identifiers hashed, or replaces the hooks and plugins', async () => {
    app = createSonicJSApp({ auth: { extendBetterAuth: (o: any) => ({ ...o, databaseHooks: {}, verification: { ...o.verification, storeIdentifier: 'hashed' } }) } } as never)
    for (let i = 0; i < 5; i++) expect(await send()).toBe(200)
    expect(await send()).toBe(429)
    expect((await post('/auth/sign-in/email-otp', { email: EMAIL, otp: lastCode() })).status).toBe(200)
  })

  it('answers the same for unknown emails and accounts with a second factor', async () => {
    db.raw.exec(TWO_FACTOR_USER)
    const known = await answers(EMAIL)
    expect(known[5]).toMatch(/^429 /)
    expect(await answers('nobody@sonic.test')).toEqual(known)
    mails = []
    expect(await answers('two@sonic.test')).toEqual(known)
    expect(mails).toHaveLength(0)
  })

  it('requests sent at the same time stay within the limit, which ends after an hour', async () => {
    const statuses = await Promise.all(Array.from({ length: 12 }, () => send()))
    expect(statuses.filter((s) => s === 200)).toHaveLength(5)
    db.raw.prepare('UPDATE auth_verification SET expires_at = expires_at - 3600001').run()
    expect(await send()).toBe(200)
    expect(db.raw.prepare("SELECT COUNT(*) AS n FROM auth_verification WHERE identifier LIKE 'sent:%'").get()).toEqual({ n: 1 }) // the old ones are gone
  })

  it('too many requests for codes from an IP address do not block signing in from it', async () => {
    await send()
    for (let i = 0; i < 61; i++) await post(SEND, { email: 'not-an-email', type: 'sign-in' }, '198.51.100.3')
    expect((await post(SEND, { email: EMAIL, type: 'sign-in' }, '198.51.100.3')).status).toBe(429)
    expect((await post('/auth/sign-in/email-otp', { email: EMAIL, otp: lastCode() }, '198.51.100.3')).status).toBe(200)
  })

  it.each([[SEND, 200], ['/auth/forget-password/email-otp', 200], ['/auth/sign-in/email-otp', 400], ['/auth/sign-in/email-otp/', 0]])('limits %s per IP address', async (path, ok) => {
    for (let i = 0; i < 60; i++) {
      const { status } = await post(path, { email: `person${i}@sonic.test`, type: 'sign-in', otp: '000000' }, '198.51.100.1')
      if (ok) expect(status).toBe(ok)
      else expect(status).not.toBe(429)
    }
    expect((await post(path, { email: 'last@sonic.test', type: 'sign-in', otp: '000000' }, '198.51.100.1')).status).toBe(429)
    expect((await post(path, { email: 'last@sonic.test', type: 'sign-in', otp: '000000' }, '198.51.100.2')).status).not.toBe(429)
  })
})

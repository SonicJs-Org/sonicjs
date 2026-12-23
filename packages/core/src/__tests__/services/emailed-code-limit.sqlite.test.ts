import { readFileSync } from 'node:fs'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createSonicJSApp } from '../../app'
import { OTPService } from '../../plugins/core-plugins/otp-login-plugin/otp-service'
import { createTestD1 } from '../utils/d1-sqlite'

let mails: string[]
const EMAIL = 'someone@sonic.test'
const SEND = '/auth/email-otp/send-verification-otp'
let db: ReturnType<typeof createTestD1>
let kv: Map<string, string>
let ip = 0

beforeEach(() => {
  db = createTestD1()
  db.raw.exec(readFileSync(new URL('../../../migrations/0005_otp_codes.sql', import.meta.url), 'utf8'))
  db.raw.prepare(`INSERT INTO auth_user (id, email, first_name, last_name, role, is_active, created_at, updated_at) VALUES ('u', ?, 'Some', 'One', 'viewer', 1, 0, 0)`).run(EMAIL)
  kv = new Map()
  mails = []
  db.raw.exec("CREATE TABLE IF NOT EXISTS plugins (id TEXT PRIMARY KEY, settings TEXT)")
  db.raw.prepare("INSERT OR REPLACE INTO plugins (id, settings) VALUES ('email', ?)").run(JSON.stringify({ apiKey: 'k', fromEmail: 'cms@sonic.test' }))
  vi.stubGlobal('fetch', async (url: string, init: { body: string }) => { if (String(url).includes('resend')) mails.push(JSON.parse(init.body).html); return new Response('{}') })
})
afterEach(() => vi.unstubAllGlobals())

const app = createSonicJSApp()
const CACHE_KV = {
  get: async (key: string, type?: unknown) => { const v = kv.get(key) ?? null; return v && type === 'json' ? JSON.parse(v) : v },
  put: async (key: string, value: string) => void kv.set(key, value),
  delete: async (key: string) => void kv.delete(key),
  list: async () => ({ keys: [], list_complete: true }),
}
// A new IP address each time, unless given: the limit per IP address has its own test.
const post = async (path: string, json: object, from = `192.0.2.${++ip % 250}`) => {
  const env = { DB: db, CACHE_KV, JWT_SECRET: 'test-secret-at-least-32-characters-long', BETTER_AUTH_SECRET: 'test-secret-at-least-32-characters-long', ENVIRONMENT: 'development' }
  return app.fetch(new Request(`http://localhost${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: 'http://localhost', 'cf-connecting-ip': from }, body: JSON.stringify(json) }), env as never, { waitUntil() {}, passThroughOnException() {} } as never)
}
const send = async (email = EMAIL, type = 'sign-in', path = SEND) => (await post(path, { email, type })).status
const lastCode = () => />(\d{6})</.exec(mails.at(-1)!)![1]!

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

  it('counts every kind of code and spelling of the address together', async () => {
    expect(await send(EMAIL, 'forget-password')).toBe(200)
    expect(await send(EMAIL.toUpperCase(), 'email-verification')).toBe(200)
    expect(await send(EMAIL, '', '/auth/email-otp/request-password-reset')).toBe(200)
    expect(await send(EMAIL, '', '/auth/forget-password/email-otp')).toBe(200)
    expect((await post('/auth/email-otp/request-email-change', { newEmail: EMAIL })).status).toBe(401)
    expect(await send()).toBe(429)
    expect(await send('other@sonic.test')).toBe(200)
  })

  it('answers the same for unknown emails and accounts with a second factor', async () => {
    db.raw.exec(`INSERT INTO auth_user (id, email, first_name, last_name, role, is_active, two_factor_enabled, created_at, updated_at) VALUES ('two', 'two@sonic.test', 'T', 'F', 'viewer', 1, 1, 0, 0);
      INSERT INTO auth_two_factor (id, user_id, secret, backup_codes, verified, created_at, updated_at) VALUES ('t', 'two', 's', 'b', 1, 0, 0)`)
    const answers = async (email: string) => {
      const seen: string[] = []
      for (let i = 0; i < 6; i++) { const r = await post(SEND, { email, type: 'sign-in' }); seen.push(`${r.status} ${await r.text()}`) }
      return seen
    }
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
    await send('never-again@sonic.test')
    db.raw.prepare("INSERT INTO otp_codes (id, user_email, code, expires_at, created_at) VALUES ('p', 'plugin@sonic.test', '1', 1, ?)").run(Date.now())
    db.raw.prepare('UPDATE otp_codes SET created_at = created_at - 3600001').run()
    expect(await send()).toBe(200)
    expect(db.raw.prepare('SELECT COUNT(*) AS n FROM otp_codes').get()).toEqual({ n: 2 }) // the plugin's, and the new one
  })

  it("leaves the OTP Login plugin's codes and statistics alone", async () => {
    for (let i = 0; i < 5; i++) await send()
    const otp = new OTPService(db as never)
    const settings = { codeLength: 6, codeExpiryMinutes: 10, maxAttempts: 3, rateLimitPerHour: 5, allowNewUserRegistration: false } as never
    expect(await otp.createOTPCode(EMAIL, settings)).not.toBeNull()
    expect((await otp.getStats()).total).toBe(1)
    expect((await otp.verifyCode(`better-auth:${EMAIL}`, '', settings)).valid).toBe(false)
  })

  it('an invalid address stays a 400', async () => {
    for (let i = 0; i < 6; i++) expect(await send('not-an-email')).toBe(400)
  })

  it.each([[SEND, 200], ['/auth/sign-in/email-otp', 400], ['/auth/sign-in/email-otp/', 0]])('limits %s per IP address', async (path, ok) => {
    for (let i = 0; i < 30; i++) {
      const { status } = await post(path, { email: `person${i}@sonic.test`, type: 'sign-in', otp: '000000' }, '198.51.100.1')
      if (ok) expect(status).toBe(ok)
      else expect(status).not.toBe(429)
    }
    expect((await post(path, { email: 'last@sonic.test', type: 'sign-in', otp: '000000' }, '198.51.100.1')).status).toBe(429)
    expect((await post(path, { email: 'last@sonic.test', type: 'sign-in', otp: '000000' }, '198.51.100.2')).status).not.toBe(429)
  })
})

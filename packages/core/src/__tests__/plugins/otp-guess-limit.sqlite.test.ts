import { readFileSync } from 'node:fs'
import { beforeEach, describe, expect, it } from 'vitest'
import { createSonicJSApp } from '../../app'
import { OTPService, type OTPSettings } from '../../plugins/core-plugins/otp-login-plugin/otp-service'
import { createTestD1 } from '../utils/d1-sqlite'

const EMAIL = 'someone@sonic.test'
const settings = { codeLength: 6, codeExpiryMinutes: 10, maxAttempts: 3, rateLimitPerHour: 5, allowNewUserRegistration: false } as OTPSettings
let db: ReturnType<typeof createTestD1>
let otp: OTPService

beforeEach(() => {
  db = createTestD1()
  db.raw.exec(readFileSync(new URL('../../../migrations/0005_otp_codes.sql', import.meta.url), 'utf8'))
  otp = new OTPService(db as never)
})

const create = async (email = EMAIL) => (await otp.createOTPCode(email, settings))!
const wrongFor = (code: string) => (code === '000000' ? '000001' : '000000')
const guess = async (code: string, email = EMAIL) => (await otp.verifyCode(email, code, settings)).valid
const row = (id: string) => db.raw.prepare('SELECT used, used_at, attempts FROM otp_codes WHERE id = ?').get(id) as { used: number; used_at: number | null; attempts: number }

describe('one-time code guesses', () => {
  it('a code works once, also after fewer wrong guesses than the limit', async () => {
    const { id, code } = await create()
    expect(await guess(wrongFor(code))).toBe(false)
    expect(await guess(wrongFor(code))).toBe(false)
    expect(row(id)).toEqual({ used: 0, used_at: null, attempts: 2 })
    expect(await guess(code, EMAIL.toUpperCase())).toBe(true)
    expect(row(id)).toEqual({ used: 1, used_at: expect.any(Number), attempts: 3 })
    expect(await guess(code)).toBe(false)
  })

  it('the right code is refused once the wrong guesses reach the limit, with the same error', async () => {
    const { id, code } = await create()
    const wrong = await otp.verifyCode(EMAIL, wrongFor(code), settings)
    for (let i = 0; i < 2; i++) await guess(wrongFor(code))
    expect(await otp.verifyCode(EMAIL, code, settings)).toEqual(wrong)
    expect(await otp.verifyCode('nobody@sonic.test', code, settings)).toEqual(wrong)
    expect(row(id)).toEqual({ used: 0, used_at: null, attempts: 3 })
  })

  it('guesses sent at the same time do not get past the limit', async () => {
    const { code } = await create()
    const guesses = await Promise.all([...Array(3).fill(wrongFor(code)), code].map((c) => guess(c)))
    expect(guesses).toEqual([false, false, false, false])
  })

  it('only one of two requests with the right code signs in', async () => {
    const { code } = await create()
    expect((await Promise.all([guess(code), guess(code)])).filter(Boolean)).toHaveLength(1)
  })

  it('a guess counts against every open code, and an earlier code still works', async () => {
    const [first, second] = [await create(), await create()]
    await guess([first.code, second.code].includes('000000') ? '999999' : '000000')
    expect([row(first.id).attempts, row(second.id).attempts]).toEqual([1, 1])
    if (first.code !== second.code) {
      expect(await guess(first.code)).toBe(true)
      expect(row(second.id).used).toBe(0)
    }
  })

  it("leaves other people's codes, and expired ones, alone", async () => {
    const other = await create('other@sonic.test')
    const old = await create()
    db.raw.prepare('UPDATE otp_codes SET expires_at = ? WHERE id = ?').run(Date.now() - 1, old.id)
    expect(await guess(old.code)).toBe(false)
    expect([row(old.id).attempts, row(other.id).attempts]).toEqual([0, 0])
    expect(await guess(other.code, 'other@sonic.test')).toBe(true)
  })

  it('codes requested at the same time stay within the hourly limit', async () => {
    const made = await Promise.all(Array.from({ length: 12 }, () => otp.createOTPCode(EMAIL, settings)))
    expect(made.filter(Boolean)).toHaveLength(5)
    expect(await create('other@sonic.test')).toMatchObject({ user_email: 'other@sonic.test' })
    db.raw.prepare('UPDATE otp_codes SET created_at = created_at - 3600001 WHERE user_email = ?').run(EMAIL)
    expect(await otp.createOTPCode(EMAIL, settings)).not.toBeNull()
  })
})

describe('POST /auth/otp', () => {
  it('stops guessing over HTTP, and answers 429 when too many codes are asked for at once', async () => {
    const env = { DB: db, JWT_SECRET: 'test-secret-at-least-32-characters-long', BETTER_AUTH_SECRET: 'test-secret-at-least-32-characters-long', ENVIRONMENT: 'development' }
    const app = createSonicJSApp()
    const post = (path: string, json: object) =>
      app.fetch(new Request(`http://localhost${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: 'http://localhost' }, body: JSON.stringify(json) }), env as never, { waitUntil() {}, passThroughOnException() {} } as never)
    db.raw.prepare(`INSERT INTO auth_user (id, email, first_name, last_name, role, is_active, created_at, updated_at) VALUES ('u', ?, 'Some', 'One', 'viewer', 1, 0, 0)`).run(EMAIL)

    const { dev_code: first } = (await (await post('/auth/otp/request', { email: EMAIL })).json()) as { dev_code: string }
    expect((await post('/auth/otp/verify', { email: EMAIL, code: first })).status).toBe(200)

    const { dev_code: code } = (await (await post('/auth/otp/request', { email: EMAIL })).json()) as { dev_code: string }
    for (let i = 0; i < 3; i++) expect((await post('/auth/otp/verify', { email: EMAIL, code: wrongFor(code) })).status).toBe(401)
    const res = await post('/auth/otp/verify', { email: EMAIL, code })
    expect([res.status, await res.json()]).toEqual([401, { error: 'Invalid or expired code' }])
    expect(res.headers.get('set-cookie') ?? '').not.toContain('auth_token=')

    const asked = await Promise.all(Array.from({ length: 6 }, () => post('/auth/otp/request', { email: EMAIL })))
    expect(asked.map((r) => r.status).sort()).toEqual([200, 200, 200, 429, 429, 429])
  })
})

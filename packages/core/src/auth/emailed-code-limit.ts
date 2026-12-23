import type { Context } from 'hono'
import type { D1Database } from '@cloudflare/workers-types'
import { normalizeAuthPath, readBody } from './passwordless-second-factor-guard'

/** Better Auth's routes that email a code, and the field with the address it goes to. */
const SEND_PATHS: Record<string, string> = {
  '/auth/email-otp/send-verification-otp': 'email',
  '/auth/email-otp/request-password-reset': 'email',
  '/auth/forget-password/email-otp': 'email',
  '/auth/email-otp/request-email-change': 'newEmail',
}
const CODES_PER_HOUR = 5
const HOUR_MS = 60 * 60 * 1000

/**
 * Better Auth allows three guesses per code, but any number of codes, so without a limit on codes there is
 * none on guesses. Known and unknown emails count alike, so the 429 doesn't tell whether there is an account.
 *
 * Counted in `otp_codes`, not `auth_verification`: there, a request that uses up a value by its identifier
 * could remove the count. The prefix keeps these rows apart from the OTP Login plugin's codes.
 */
export async function limitEmailedCodes(c: Context<{ Bindings: { DB: D1Database } }>): Promise<Response | null> {
  if (c.req.method !== 'POST') return null
  const path = normalizeAuthPath(new URL(c.req.url).pathname)
  if (!Object.prototype.hasOwnProperty.call(SEND_PATHS, path)) return null
  const email = (await readBody(c))?.[SEND_PATHS[path]!]
  if (typeof email !== 'string' || !email.includes('@')) return null // Better Auth refuses it

  const key = `better-auth:${email.toLowerCase()}`
  const now = Date.now()
  const counted = await c.env.DB.prepare(`
    INSERT INTO otp_codes (id, user_email, code, expires_at, created_at)
    SELECT ?, ?, '', 0, ?
    WHERE (SELECT COUNT(*) FROM otp_codes WHERE user_email = ? AND created_at > ?) < ?
  `).bind(crypto.randomUUID(), key, now, key, now - HOUR_MS, CODES_PER_HOUR).run()
  // Everyone's old counts, as an address may never come back. A range, so that it uses the index.
  await c.env.DB.prepare(`DELETE FROM otp_codes WHERE user_email >= 'better-auth:' AND user_email < 'better-auth;' AND created_at <= ?`)
    .bind(now - HOUR_MS).run()
  if (counted.meta.changes) return null
  return c.json({ code: 'TOO_MANY_REQUESTS', message: 'Too many requests. Please try again in an hour.' }, 429)
}

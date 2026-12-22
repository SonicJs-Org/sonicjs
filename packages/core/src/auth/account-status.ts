import type { D1Database, D1PreparedStatement } from '@cloudflare/workers-types'
import { APIError } from 'better-auth/api'
import type { Context } from 'hono'
import type { Bindings } from '../app'
import type { ExtendBetterAuth, SonicJSAuth } from './config'
import { retryTransientD1 } from '../services/d1-retry'
import { normalizeAuthPath, readBody } from './passwordless-second-factor-guard'

type Account = { is_active: number; access_valid_after?: number | null }

async function readAccount(db: D1Database, userId: string): Promise<Account | null> {
  try {
    return await db.prepare('SELECT is_active, access_valid_after FROM auth_user WHERE id = ?').bind(userId).first<Account>()
  } catch (error) {
    // Upgraded, but the column isn't there yet: nobody can have been reactivated since.
    if (!String(error).includes('no such column')) throw error
    return db.prepare('SELECT is_active FROM auth_user WHERE id = ?').bind(userId).first<Account>()
  }
}

/**
 * Whether the account is active and, given when a session or token was issued (in ms), whether that
 * was after the account was last switched on. Throws when D1 can't say, so callers must refuse on error.
 */
export async function isActiveAccount(db: D1Database, userId: string, issuedAt?: number): Promise<boolean> {
  try {
    // Runs on every signed-in request, so give up quickly.
    const account = await retryTransientD1(() => readAccount(db, userId), 3)
    if (account?.is_active !== 1) return false
    if (issuedAt === undefined || !account.access_valid_after) return true
    return issuedAt >= account.access_valid_after
  } catch (error) {
    console.error('[account-status] could not read the account', error)
    throw error
  }
}

/**
 * Waits for the next whole second and returns it: the `access_valid_after` for an account about to be
 * switched on. JWTs, API keys and D1 sessions only store whole seconds, so anything from before the
 * switch is then older than it, and nothing after it is. Call it before writing.
 */
export async function nextAccessStart(): Promise<number> {
  const start = (Math.floor(Date.now() / 1000) + 1) * 1000
  for (let left = start - Date.now(); left > 0; left = start - Date.now()) {
    await new Promise((resolve) => setTimeout(resolve, left))
  }
  return start
}

/** When the account was last switched on, in ms, or 0. Anything issued before it is refused. */
export async function accessValidAfter(db: D1Database, userId: string): Promise<number> {
  return (await readAccount(db, userId))?.access_valid_after ?? 0
}

/**
 * Cancels emailed links and codes, and sign-ins waiting for a second factor. Goes in the same batch as the status change, after it, and
 * does nothing when an account that was already active is activated again.
 */
export function cancelPendingSignIns(db: D1Database, userId: string, validAfter = 0, previousEmail: string | null = null): D1PreparedStatement {
  return db
    .prepare(
      `DELETE FROM auth_verification WHERE EXISTS (
         SELECT 1 FROM auth_user, (SELECT lower(?) AS previous) WHERE id = ? AND (is_active = 0 OR access_valid_after = ?) AND (
           lower(auth_verification.identifier) IN (${CODE_TYPES.flatMap((type) => [`'${type}-otp-' || lower(email)`, `'${type}-otp-' || previous`]).join(', ')})
           OR auth_verification.value = auth_user.id
           OR lower(CASE WHEN json_valid(auth_verification.value) THEN json_extract(auth_verification.value, '$.email') END) IN (lower(email), previous)
         )
       )`,
    )
    .bind(previousEmail, userId, validAfter)
}

/**
 * Refuses an inactive account a new session, and keeps its password and social logins as they are: an
 * emailed link can make Better Auth drop them, and a social sign-in can add one, before the session is
 * refused. A plugin, so an app's own `databaseHooks` can't replace it.
 */
export const accountStatusPlugin = (db: D1Database) => {
  const before = async ({ userId }: { userId: string }) => {
    if (!(await isActiveAccount(db, userId))) {
      throw new APIError('FORBIDDEN', { code: 'ACCOUNT_DEACTIVATED', message: 'Account is deactivated' })
    }
  }
  // Only the sign-ins: deleting the user has to delete the logins too.
  const beforeDelete = async (account: { userId: string }, context?: { path?: string } | null) => {
    if (context?.path === '/magic-link/verify' || context?.path === '/sign-in/email-otp') await before(account)
  }
  // Better Auth's own password reset stores the user's id. Not stored, its link doesn't work, and the answer is the same.
  const beforeVerification = async ({ value }: { value: string }) => {
    const inactive = await db.prepare('SELECT 1 FROM auth_user WHERE id = ? AND is_active = 0').bind(value).first()
    return inactive ? false : undefined
  }
  return {
    id: 'sonicjs-account-status',
    init: () => ({
      options: {
        databaseHooks: {
          session: { create: { before } },
          account: { create: { before }, delete: { before: beforeDelete } },
          verification: { create: { before: beforeVerification } },
        },
      },
    }),
  }
}

const CODE_TYPES = ['sign-in', 'forget-password', 'email-verification']

/** Clears emailed codes through Better Auth, which also finds them when an app stores their identifiers hashed. */
async function clearEmailedCodes(auth: SonicJSAuth, email: string): Promise<void> {
  const { internalAdapter } = await auth.$context
  for (const type of CODE_TYPES) await internalAdapter.deleteVerificationByIdentifier(`${type}-otp-${email.toLowerCase()}`)
}

/**
 * Whether the account Better Auth would use for this email is inactive. Unknown emails are not.
 * Lowercased here, as Better Auth does: SQLite's lower() only knows ASCII.
 */
async function isInactiveEmail(db: D1Database, email: string): Promise<boolean> {
  const row = await retryTransientD1(
    () => db.prepare('SELECT is_active FROM auth_user WHERE email = ?').bind(email.toLowerCase()).first<{ is_active: number }>(),
    3,
  )
  return row !== null && row.is_active !== 1
}

const CODE_PATHS = new Set([
  '/auth/sign-in/email-otp',
  '/auth/email-otp/check-verification-otp',
  '/auth/email-otp/reset-password',
  '/auth/email-otp/verify-email',
])

/**
 * The request with a wrong code in place of the one sent, if the account is inactive. A right one could
 * change its password before the session is refused. Better Auth then answers, and counts, as for any
 * wrong code, however the app stores them, so nobody can tell that the account is inactive.
 */
export async function withoutInactiveCode(c: Context<{ Bindings: Bindings }>): Promise<Request> {
  const request = c.req.raw
  if (request.method !== 'POST' || !CODE_PATHS.has(normalizeAuthPath(new URL(request.url).pathname))) return request
  const body = await readBody(c as never)
  if (typeof body?.email !== 'string' || typeof body.otp !== 'string') return request
  if (!(await isInactiveEmail(c.env.DB, body.email))) return request
  const headers = new Headers(request.headers)
  headers.delete('content-length')
  const wrong = { ...body, otp: crypto.randomUUID() }
  // Sent on in the format it came in, with the same header: Better Auth refuses most and repeats the header in its answer.
  const [type, ...parameters] = (headers.get('content-type') ?? '').split(';')
  let text = JSON.stringify(wrong)
  if (type!.trim().toLowerCase() === 'application/x-www-form-urlencoded') text = new URLSearchParams(wrong as never).toString()
  if (type!.trim().toLowerCase() === 'multipart/form-data') {
    const form = new FormData()
    for (const [name, value] of Object.entries(wrong)) form.append(name, value as string)
    const encoded = new Response(form)
    const boundaryOf = (header: string) => /boundary="?([^";]+)/i.exec(header)?.[1] ?? ''
    const boundary = boundaryOf(encoded.headers.get('content-type') ?? '')
    text = (await encoded.text()).replaceAll(boundary, () => boundaryOf(parameters.join(';')))
  }
  // As bytes: a string without a content type would get one.
  return new Request(request.url, { method: 'POST', headers, body: new TextEncoder().encode(text) })
}

/**
 * Clears an inactive or deleted user's emailed codes and stored sessions, also the codes sent to
 * `previousEmail`; does nothing while they are active. Only a clean-up for the sessions:
 * isActiveAccount is what refuses them, now and after reactivation.
 */
export async function endUserAccess(
  env: Bindings,
  userId: string,
  baseURL: string,
  extendBetterAuth?: ExtendBetterAuth,
  previousEmail?: string,
): Promise<void> {
  try {
    const { createAuth } = await import('./config')
    const auth = createAuth(env, extendBetterAuth, baseURL)
    const user = await env.DB.prepare('SELECT email, is_active FROM auth_user WHERE id = ?').bind(userId).first<{ email: string; is_active: number }>()
    if (user?.is_active === 1) return
    const emails = new Set([user?.email, previousEmail].filter((email) => email !== undefined))
    const results = await Promise.allSettled([
      ...[...emails].map((email) => clearEmailedCodes(auth, email)),
      auth.$context.then(({ internalAdapter }) => internalAdapter.deleteUserSessions(userId)),
    ])
    for (const result of results) if (result.status === 'rejected') throw result.reason
  } catch (error) {
    console.error('[account-status] could not end sessions or codes', error)
  }
}

/** The request without its session, for Better Auth's own endpoints, which read the session themselves. */
export async function withoutSession(request: Request, auth: SonicJSAuth): Promise<Request> {
  const { sessionToken, sessionData } = (await auth.$context).authCookies
  const headers = new Headers(request.headers)
  const kept = (headers.get('Cookie') ?? '').split(';').filter((cookie) => {
    const name = cookie.split('=')[0]!.trim()
    return name !== sessionToken.name && name !== sessionData.name && !name.startsWith(`${sessionData.name}.`)
  })
  headers.set('Cookie', kept.join(';'))
  headers.delete('Authorization')
  return new Request(request, { headers })
}

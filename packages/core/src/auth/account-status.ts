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
export function cancelPendingSignIns(db: D1Database, userId: string, validAfter = 0): D1PreparedStatement {
  return db
    .prepare(
      `DELETE FROM auth_verification WHERE EXISTS (
         SELECT 1 FROM auth_user WHERE id = ? AND (is_active = 0 OR access_valid_after = ?) AND (
           lower(auth_verification.identifier) IN (${CODE_TYPES.map((type) => `'${type}-otp-' || lower(email)`).join(', ')})
           OR auth_verification.value = auth_user.id
           OR lower(CASE WHEN json_valid(auth_verification.value) THEN json_extract(auth_verification.value, '$.email') END) = lower(email)
         )
       )`,
    )
    .bind(userId, validAfter)
}

/** Refuses new sessions for inactive accounts. A plugin, so an app's own `databaseHooks` can't replace it. */
export const accountStatusPlugin = (db: D1Database) => ({
  id: 'sonicjs-account-status',
  init: () => ({
    options: {
      databaseHooks: {
        session: {
          create: {
            before: async (session: { userId: string }) => {
              if (!(await isActiveAccount(db, session.userId))) {
                throw new APIError('FORBIDDEN', { code: 'ACCOUNT_DEACTIVATED', message: 'Account is deactivated' })
              }
            },
          },
        },
      },
    },
  }),
})

const CODE_TYPES = ['sign-in', 'forget-password', 'email-verification']

/** Clears emailed codes through Better Auth, which also finds them when an app stores their identifiers hashed. */
async function clearEmailedCodes(auth: SonicJSAuth, email: string): Promise<void> {
  const { internalAdapter } = await auth.$context
  for (const type of CODE_TYPES) await internalAdapter.deleteVerificationByIdentifier(`${type}-otp-${email.toLowerCase()}`)
}

/** Whether the account Better Auth would use for this email is inactive. Unknown emails are not. */
export async function isInactiveEmail(db: D1Database, email: string): Promise<boolean> {
  const row = await retryTransientD1(
    () => db.prepare('SELECT is_active FROM auth_user WHERE email = lower(?)').bind(email).first<{ is_active: number }>(),
    3,
  )
  return row !== null && row.is_active !== 1
}

const CODE_PATHS = new Set(['/auth/sign-in/email-otp', '/auth/email-otp/reset-password', '/auth/email-otp/verify-email'])

/**
 * Drops an inactive account's codes before Better Auth handles a request that would use one: it could
 * change the password, or delete it, before the session is refused. Better Auth then answers as it
 * does for any wrong code, so nobody can tell that the account is inactive.
 */
export async function dropCodesOfInactiveAccount(c: Context<{ Bindings: Bindings }>, auth: SonicJSAuth): Promise<void> {
  if (c.req.method !== 'POST' || !CODE_PATHS.has(normalizeAuthPath(new URL(c.req.url).pathname))) return
  const email = (await readBody(c as never))?.email
  if (typeof email === 'string' && (await isInactiveEmail(c.env.DB, email))) await clearEmailedCodes(auth, email)
}

/**
 * Clears an inactive user's emailed codes and stored sessions; does nothing while they are active. Only a clean-up for the sessions:
 * isActiveAccount is what refuses them, now and after reactivation.
 */
export async function endUserAccess(
  env: Bindings,
  userId: string,
  baseURL: string,
  extendBetterAuth?: ExtendBetterAuth,
): Promise<void> {
  try {
    const { createAuth } = await import('./config')
    const auth = createAuth(env, extendBetterAuth, baseURL)
    const user = await env.DB.prepare('SELECT email FROM auth_user WHERE id = ? AND is_active = 0').bind(userId).first<{ email: string }>()
    if (!user) return
    const results = await Promise.allSettled([
      clearEmailedCodes(auth, user.email),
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

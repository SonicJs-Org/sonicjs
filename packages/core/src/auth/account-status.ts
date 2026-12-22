import type { D1Database, D1PreparedStatement } from '@cloudflare/workers-types'
import { APIError } from 'better-auth/api'
import type { Bindings } from '../app'
import type { ExtendBetterAuth, SonicJSAuth } from './config'
import { retryTransientD1 } from '../services/d1-retry'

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
           lower(auth_verification.identifier) IN ('sign-in-otp-' || lower(email), 'forget-password-otp-' || lower(email))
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

/**
 * Clears a user's stored sessions, and the emailed codes cancelPendingSignIns can't recognise when an
 * app stores their identifiers hashed. isActiveAccount is what refuses the sessions, now and after reactivation.
 */
export async function endUserSessions(
  env: Bindings,
  userId: string,
  baseURL: string,
  extendBetterAuth?: ExtendBetterAuth,
): Promise<void> {
  try {
    const { createAuth } = await import('./config')
    const { internalAdapter } = await createAuth(env, extendBetterAuth, baseURL).$context
    await internalAdapter.deleteUserSessions(userId)
    const user = await env.DB.prepare('SELECT email FROM auth_user WHERE id = ?').bind(userId).first<{ email: string }>()
    for (const type of user ? ['sign-in', 'forget-password'] : []) {
      await internalAdapter.deleteVerificationByIdentifier(`${type}-otp-${user!.email.toLowerCase()}`)
    }
  } catch (error) {
    console.error('[account-status] could not end sessions', error)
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

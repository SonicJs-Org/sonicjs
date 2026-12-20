import type { D1Database } from '@cloudflare/workers-types'

/**
 * Stamp `auth_user.last_login_at` (ms), never moving it back: two sign-ins at once can finish out of order.
 * Never throws: a failed write must not fail the sign-in.
 */
export async function recordLogin(db: D1Database, userId: string): Promise<void> {
  try {
    await db
      .prepare('UPDATE auth_user SET last_login_at = MAX(COALESCE(last_login_at, 0), ?) WHERE id = ?')
      .bind(Date.now(), userId)
      .run()
  } catch (error) {
    console.error('[last-login] could not record sign-in', error)
  }
}

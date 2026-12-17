import type { D1Database } from '@cloudflare/workers-types'

/** Stamp `auth_user.last_login_at` (ms). Never throws: a failed write must not fail the sign-in. */
export async function recordLogin(db: D1Database, userId: string): Promise<void> {
  try {
    await db.prepare('UPDATE auth_user SET last_login_at = ? WHERE id = ?').bind(Date.now(), userId).run()
  } catch (error) {
    console.error('[last-login] could not record sign-in', error)
  }
}

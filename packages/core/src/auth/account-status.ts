import type { D1Database } from '@cloudflare/workers-types'
import type { Bindings } from '../app'
import type { ExtendBetterAuth, SonicJSAuth } from './config'
import { retryTransientD1 } from '../services/d1-retry'

/** False for a deactivated or deleted account. Throws when D1 can't say, so callers must refuse on error. */
export async function isActiveAccount(db: D1Database, userId: string): Promise<boolean> {
  try {
    // Runs on every signed-in request, so give up quickly.
    const row = await retryTransientD1(
      () => db.prepare('SELECT is_active FROM auth_user WHERE id = ?').bind(userId).first<{ is_active: number }>(),
      3,
    )
    return row?.is_active === 1
  } catch (error) {
    console.error('[account-status] could not read the account', error)
    throw error
  }
}

/**
 * End a deactivated user's sessions, so reactivating them doesn't revive one. Best effort: until
 * then, the per-request check in app.ts is what refuses them.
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

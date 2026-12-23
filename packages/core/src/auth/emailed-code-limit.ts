import { APIError } from 'better-auth/api'
import type { D1Database } from '@cloudflare/workers-types'

const CODES_PER_HOUR = 5
const HOUR_MS = 60 * 60 * 1000
export const TOO_MANY_CODES = { message: 'Too many requests. Please try again in an hour.', code: 'TOO_MANY_REQUESTS' }

/**
 * Routes that store the same code again after checking it. Not those of the phone and second-factor plugins,
 * whose codes aren't emailed or have their own limit.
 */
const STORES_AGAIN = /^\/(email-otp\/(check-verification-otp|reset-password)|two-factor\/.*|phone-number\/.*)$/

/** As Better Auth hashes identifiers, so that one it already hashed gives the same count, and no address is stored. */
async function digest(identifier: string): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(identifier)))
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '')
}

/**
 * Counts a code for this identifier (its kind and address), unless the hour's are used up. In one statement,
 * so requests sent at the same time can't get past the limit. The random part keeps a request that uses up a
 * value by its identifier from removing a count.
 */
export async function countEmailedCode(db: D1Database, identifier: string): Promise<boolean> {
  const now = Date.now()
  const key = `sent:${identifier.includes('-otp-') ? await digest(identifier) : identifier}`
  const { meta } = await db.prepare(`
    INSERT INTO auth_verification (id, identifier, value, expires_at, created_at, updated_at)
    SELECT ?, ?, '', ?, ?, ?
    WHERE (SELECT COUNT(*) FROM auth_verification WHERE identifier >= ? AND identifier < ? AND expires_at > ?) < ?
  `).bind(
    crypto.randomUUID(), `${key}:${crypto.randomUUID()}`, now + HOUR_MS, now, now,
    `${key}:`, `${key};`, now, CODES_PER_HOUR
  ).run()
  // Everyone's, as an address may never come back. A range, so that it uses the index.
  try {
    await db.prepare(`DELETE FROM auth_verification WHERE identifier >= 'sent:' AND identifier < 'sent;' AND expires_at <= ?`).bind(now).run()
  } catch (error) {
    console.error('[auth] could not remove expired code counts', error) // the next request will
  }
  return meta.changes > 0
}

/** The kind of code a route sends, unless the request names it. Any other route that sends one verifies the address. */
const NAMES_KIND = new Set(['/email-otp/send-verification-otp', 'virtual:']) // `virtual:` is a call from the app's own code
const RESET_PATHS = new Set(['/email-otp/request-password-reset', '/forget-password/email-otp'])

type AuthContext = { path?: string; body?: { email?: unknown; type?: unknown } } | null

/**
 * Better Auth allows three guesses per code but any number of codes, so without a limit on codes there is none
 * on guesses. It stores a code before it looks for the account, so the 429 doesn't tell whether there is one.
 */
export const emailedCodeLimitPlugin = (db: D1Database) => {
  // Per request and identifier, as Better Auth may store a code twice.
  const requests = new WeakMap<object, Map<string, boolean>>()
  const count = async (identifier: string, context?: AuthContext) => {
    const counted = (context && requests.get(context)) ?? new Map<string, boolean>()
    if (context) requests.set(context, counted)
    if (!counted.has(identifier)) counted.set(identifier, await countEmailedCode(db, identifier))
    if (!counted.get(identifier)) throw new APIError('TOO_MANY_REQUESTS', TOO_MANY_CODES)
  }
  // The kind and address of a code. An app may store the identifier in its own way.
  const sentCode = (context?: AuthContext) => {
    const { email, type } = context?.body ?? {}
    if (typeof email !== 'string') return null
    const path = context!.path ?? ''
    const kind = NAMES_KIND.has(path) ? type : RESET_PATHS.has(path) ? 'forget-password' : 'email-verification'
    return `${kind}-otp-${email.toLowerCase()}`
  }
  return {
    id: 'sonicjs-emailed-code-limit',
    init: () => ({
      options: {
        databaseHooks: {
          verification: {
            create: {
              // A new code ends in its number of wrong guesses, 0.
              before: async ({ identifier, value }: { identifier: string; value: string }, context?: AuthContext) => {
                if (value.endsWith(':0') && !STORES_AGAIN.test(context?.path ?? '')) await count(sentCode(context) ?? identifier, context)
              },
            },
            update: {
              // With `resendStrategy: 'reuse'`, sending a code again only updates it.
              before: async (_data: object, context?: AuthContext) => {
                const code = sentCode(context)
                if (code) await count(code, context)
              },
            },
            // When a code can't be stored, Better Auth deletes the previous one and tries again. Keep that one.
            delete: {
              before: async (_data: object, context?: AuthContext) =>
                context && [...(requests.get(context)?.values() ?? [])].includes(false) ? false : undefined,
            },
          },
        },
      },
    }),
  }
}

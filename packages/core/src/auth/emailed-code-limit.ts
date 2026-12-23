import { APIError } from 'better-auth/api'
import type { D1Database } from '@cloudflare/workers-types'

const CODES_PER_HOUR = 5
const HOUR_MS = 60 * 60 * 1000
export const TOO_MANY_CODES = { message: 'Too many requests. Please try again in an hour.', code: 'TOO_MANY_REQUESTS' }

/** Better Auth's routes that email a code. The others store a code again after a wrong guess. */
const SEND_PATHS = new Set([
  '/email-otp/send-verification-otp',
  '/email-otp/request-password-reset',
  '/forget-password/email-otp',
  '/email-otp/request-email-change',
])

/**
 * Counts a code for this identifier (its kind and address), unless the hour's are used up. In one statement,
 * so requests sent at the same time can't get past the limit. The random part keeps a request that uses up a
 * value by its identifier from removing a count.
 */
export async function countEmailedCode(db: D1Database, identifier: string): Promise<boolean> {
  const now = Date.now()
  const key = `sent:${identifier}`
  const { meta } = await db.prepare(`
    INSERT INTO auth_verification (id, identifier, value, expires_at, created_at, updated_at)
    SELECT ?, ?, '', ?, ?, ?
    WHERE (SELECT COUNT(*) FROM auth_verification WHERE identifier >= ? AND identifier < ? AND expires_at > ?) < ?
  `).bind(
    crypto.randomUUID(), `${key}:${crypto.randomUUID()}`, now + HOUR_MS, now, now,
    `${key}:`, `${key};`, now, CODES_PER_HOUR
  ).run()
  // Everyone's, as an address may never come back. A range, so that it uses the index.
  await db.prepare(`DELETE FROM auth_verification WHERE identifier >= 'sent:' AND identifier < 'sent;' AND expires_at <= ?`).bind(now).run()
  return meta.changes > 0
}

/**
 * Better Auth allows three guesses per code but any number of codes, so without a limit on codes there is none
 * on guesses. It stores a code before it looks for the account, so the 429 doesn't tell whether there is one.
 */
export const emailedCodeLimitPlugin = (db: D1Database) => {
  // For this request: createAuth runs once for each.
  let refused = false
  return {
    id: 'sonicjs-emailed-code-limit',
    init: () => ({
      options: {
        databaseHooks: {
          verification: {
            create: {
              before: async ({ identifier }: { identifier: string }, context?: { path?: string } | null) => {
                if (!SEND_PATHS.has(context?.path ?? '')) return
                refused ||= !(await countEmailedCode(db, identifier))
                if (refused) throw new APIError('TOO_MANY_REQUESTS', TOO_MANY_CODES)
              },
            },
            // When a code can't be stored, Better Auth deletes the previous one and tries again. Keep that one.
            delete: { before: async () => (refused ? false : undefined) },
          },
        },
      },
    }),
  }
}

import type { D1Database } from '@cloudflare/workers-types'

/**
 * Durable, cross-isolate state for the one-time post-deploy FTS key reconciliation.
 *
 * KV is deliberately not used here: a due marker with a TTL can expire before sparse traffic
 * reaches it, a same-key claim/write pair can trip the per-key write limit, and a read-then-put
 * claim is not exclusive. D1 gives us durable deadlines and a conditional UPDATE that acts as
 * the claim lock, with or without CACHE_KV configured.
 */
export const FTS_RECONCILE_STATE_TABLE_SQL = `CREATE TABLE IF NOT EXISTS documents_fts_reconcile_state (
  version TEXT NOT NULL,
  host TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'due' CHECK (status IN ('due', 'running', 'done')),
  due_at INTEGER,
  claim_token TEXT,
  claim_until INTEGER,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (version, host)
)`

export type FtsReconcileStatus = 'due' | 'running' | 'done'

export interface FtsReconcileState {
  status: FtsReconcileStatus
  due_at: number | null
  claim_until: number | null
}

/** Insert a future due deadline once; never resets an existing due/running/done state. */
export async function scheduleFtsReconcile(
  db: D1Database,
  version: string,
  host: string,
  dueAt: number,
  now = Date.now(),
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO documents_fts_reconcile_state (version, host, status, due_at, updated_at)
       VALUES (?, ?, 'due', ?, ?)
       ON CONFLICT(version, host) DO NOTHING`,
    )
    .bind(version, host, dueAt, now)
    .run()
}

export async function getFtsReconcileState(
  db: D1Database,
  version: string,
  host: string,
): Promise<FtsReconcileState | null> {
  const row = await db
    .prepare(
      `SELECT status, due_at, claim_until
       FROM documents_fts_reconcile_state
       WHERE version = ? AND host = ?`,
    )
    .bind(version, host)
    .first<FtsReconcileState>()
  if (!row) return null
  if (row.status !== 'due' && row.status !== 'running' && row.status !== 'done') return null
  return row
}

/**
 * Atomically take the claim when the deadline is due or a previous runner's claim has expired.
 * Returns true only for the caller that won the conditional UPDATE.
 */
export async function claimFtsReconcile(
  db: D1Database,
  version: string,
  host: string,
  claimToken: string,
  now: number,
  claimUntil: number,
): Promise<boolean> {
  const result = await db
    .prepare(
      `UPDATE documents_fts_reconcile_state
       SET status = 'running', claim_token = ?, claim_until = ?, updated_at = ?
       WHERE version = ? AND host = ?
         AND (
           (status = 'due' AND due_at IS NOT NULL AND due_at <= ?)
           OR (status = 'running' AND (claim_until IS NULL OR claim_until <= ?))
         )`,
    )
    .bind(claimToken, claimUntil, now, version, host, now, now)
    .run()
  return (result.meta?.changes ?? 0) > 0
}

/** Mark done only if this runner still owns the active claim. */
export async function completeFtsReconcile(
  db: D1Database,
  version: string,
  host: string,
  claimToken: string,
  now: number,
): Promise<boolean> {
  const result = await db
    .prepare(
      `UPDATE documents_fts_reconcile_state
       SET status = 'done', due_at = NULL, claim_token = NULL, claim_until = NULL, updated_at = ?
       WHERE version = ? AND host = ? AND status = 'running' AND claim_token = ?`,
    )
    .bind(now, version, host, claimToken)
    .run()
  return (result.meta?.changes ?? 0) > 0
}

/** Return a failed run to due with a retry delay, only if this runner still owns the claim. */
export async function retryFtsReconcile(
  db: D1Database,
  version: string,
  host: string,
  claimToken: string,
  retryAt: number,
  now: number,
): Promise<boolean> {
  const result = await db
    .prepare(
      `UPDATE documents_fts_reconcile_state
       SET status = 'due', due_at = ?, claim_token = NULL, claim_until = NULL, updated_at = ?
       WHERE version = ? AND host = ? AND status = 'running' AND claim_token = ?`,
    )
    .bind(retryAt, now, version, host, claimToken)
    .run()
  return (result.meta?.changes ?? 0) > 0
}

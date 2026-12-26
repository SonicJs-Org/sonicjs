import type { D1Database } from '@cloudflare/workers-types'

/**
 * Durable, cross-isolate state for the post-deploy FTS key reconciliation.
 *
 * KV is deliberately not used here: a due marker with a TTL can expire before sparse traffic
 * reaches it, a same-key claim/write pair can trip the per-key write limit, and a read-then-put
 * claim is not exclusive. D1 gives us durable deadlines and a conditional UPDATE that acts as
 * the claim lock, with or without CACHE_KV configured.
 *
 * State is keyed by core version only (the table already lives in one D1 database), so an
 * untrusted Host header cannot create unbounded rows. `deployment_id` records the deployment that
 * scheduled the state; a later rollout with a different deployment id resets the row to due.
 * Completed runs with a deployment identity stay done for that deployment (no periodic full
 * rebuild); rollouts without one re-arm after a cooldown instead of being suppressed forever.
 */
export const FTS_RECONCILE_STATE_TABLE_SQL = `CREATE TABLE IF NOT EXISTS documents_fts_reconcile_state (
  version TEXT PRIMARY KEY,
  deployment_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'due' CHECK (status IN ('due', 'running', 'done')),
  due_at INTEGER,
  claim_token TEXT,
  claim_until INTEGER,
  updated_at INTEGER NOT NULL
)`

export type FtsReconcileStatus = 'due' | 'running' | 'done'

export interface FtsReconcileState {
  deployment_id: string
  status: FtsReconcileStatus
  due_at: number | null
  claim_until: number | null
}

/**
 * Insert a future due deadline once per deployment. A new deployment id resets the existing row
 * (clearing any prior claim); repeated scheduling from the same deployment preserves pending due,
 * running, retry, and completed states.
 */
export async function scheduleFtsReconcile(
  db: D1Database,
  version: string,
  deploymentId: string,
  dueAt: number,
  now = Date.now(),
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO documents_fts_reconcile_state (version, deployment_id, status, due_at, updated_at)
       VALUES (?, ?, 'due', ?, ?)
       ON CONFLICT(version) DO UPDATE SET
         deployment_id = excluded.deployment_id,
         status = 'due',
         due_at = excluded.due_at,
         claim_token = NULL,
         claim_until = NULL,
         updated_at = excluded.updated_at
       WHERE documents_fts_reconcile_state.deployment_id <> excluded.deployment_id`,
    )
    .bind(version, deploymentId, dueAt, now)
    .run()
}

export async function getFtsReconcileState(
  db: D1Database,
  version: string,
): Promise<FtsReconcileState | null> {
  const row = await db
    .prepare(
      `SELECT deployment_id, status, due_at, claim_until
       FROM documents_fts_reconcile_state
       WHERE version = ?`,
    )
    .bind(version)
    .first<FtsReconcileState>()
  if (!row) return null
  if (row.status !== 'due' && row.status !== 'running' && row.status !== 'done') return null
  return row
}

/**
 * Atomically take the claim when the deadline is due (including a re-armed completed run) or a
 * previous runner's claim has expired. Returns true only for the caller that won the UPDATE.
 */
export async function claimFtsReconcile(
  db: D1Database,
  version: string,
  claimToken: string,
  now: number,
  claimUntil: number,
): Promise<boolean> {
  const result = await db
    .prepare(
      `UPDATE documents_fts_reconcile_state
       SET status = 'running', claim_token = ?, claim_until = ?, updated_at = ?
       WHERE version = ?
         AND (
           (status IN ('due', 'done') AND due_at IS NOT NULL AND due_at <= ?)
           OR (status = 'running' AND (claim_until IS NULL OR claim_until <= ?))
         )`,
    )
    .bind(claimToken, claimUntil, now, version, now, now)
    .run()
  return (result.meta?.changes ?? 0) > 0
}

/**
 * Mark done only if this runner still owns the active claim. `rearmAt` is null when a deployment
 * identity is available (the next deployment resets the row); otherwise it arms a cooldown re-check.
 */
export async function completeFtsReconcile(
  db: D1Database,
  version: string,
  claimToken: string,
  now: number,
  rearmAt: number | null,
): Promise<boolean> {
  const result = await db
    .prepare(
      `UPDATE documents_fts_reconcile_state
       SET status = 'done', due_at = ?, claim_token = NULL, claim_until = NULL, updated_at = ?
       WHERE version = ? AND status = 'running' AND claim_token = ?`,
    )
    .bind(rearmAt, now, version, claimToken)
    .run()
  return (result.meta?.changes ?? 0) > 0
}

/** Return a failed run to due with a retry delay, only if this runner still owns the claim. */
export async function retryFtsReconcile(
  db: D1Database,
  version: string,
  claimToken: string,
  retryAt: number,
  now: number,
): Promise<boolean> {
  const result = await db
    .prepare(
      `UPDATE documents_fts_reconcile_state
       SET status = 'due', due_at = ?, claim_token = NULL, claim_until = NULL, updated_at = ?
       WHERE version = ? AND status = 'running' AND claim_token = ?`,
    )
    .bind(retryAt, now, version, claimToken)
    .run()
  return (result.meta?.changes ?? 0) > 0
}

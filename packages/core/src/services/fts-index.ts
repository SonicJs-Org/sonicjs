import type { D1Database } from '@cloudflare/workers-types'

/**
 * Indexed document_id -> FTS5 rowid mapping.
 *
 * documents_fts.document_id is UNINDEXED, so using it as a write predicate scans the entire FTS
 * index. Every mutation instead resolves an integer rowid through documents_fts_keys (unique
 * document_id) and addresses documents_fts by rowid. The invariant is:
 *
 *   documents_fts.rowid = documents_fts_keys.fts_rowid
 *
 * All statements below must run in the same db.batch as the document row write.
 */

/**
 * Allocate above both the FTS high-water mark and the key high-water mark. During a rolling
 * deploy, old workers still insert rows into documents_fts without updating the key table; only
 * looking at documents_fts_keys would hand out a rowid those writers already consumed.
 */
const FTS_NEXT_ROWID_SQL = `(
  SELECT COALESCE(MAX(x), 0) + 1 FROM (
    SELECT MAX(rowid) AS x FROM documents_fts
    UNION ALL
    SELECT MAX(fts_rowid) AS x FROM documents_fts_keys
  )
)`

export const FTS_CREATE_KEYS_TABLE_SQL = `CREATE TABLE IF NOT EXISTS documents_fts_keys (
  fts_rowid INTEGER PRIMARY KEY,
  document_id TEXT NOT NULL UNIQUE
)`

export const FTS_ENSURE_KEY_SQL = `INSERT INTO documents_fts_keys (fts_rowid, document_id)
SELECT ${FTS_NEXT_ROWID_SQL}, ?
WHERE 1
ON CONFLICT(document_id) DO NOTHING`

/**
 * Repair a key whose mapped rowid is missing or now belongs to a different document (possible
 * when an old worker reused a rowid during rollout). A healthy mapping is left untouched so
 * normal updates keep a stable rowid.
 */
export const FTS_REPAIR_KEY_SQL = `UPDATE documents_fts_keys
SET fts_rowid = ${FTS_NEXT_ROWID_SQL}
WHERE document_id = ?
  AND NOT EXISTS (
    SELECT 1 FROM documents_fts f
    WHERE f.rowid = documents_fts_keys.fts_rowid
      AND f.document_id = documents_fts_keys.document_id
  )`

export const FTS_DELETE_BY_DOCUMENT_SQL = `DELETE FROM documents_fts
WHERE rowid = (SELECT k.fts_rowid FROM documents_fts_keys k WHERE k.document_id = ?)
  AND document_id = ?`

export const FTS_DELETE_KEY_BY_DOCUMENT_SQL =
  'DELETE FROM documents_fts_keys WHERE document_id = ?'

export const FTS_INSERT_BY_DOCUMENT_SQL = `INSERT INTO documents_fts (
  rowid, title, slug, body, document_id, type_id, status, created_at, updated_at, tenant_id, is_published
)
SELECT k.fts_rowid, ?, ?, ?, k.document_id, ?, ?, ?, ?, ?, ?
FROM documents_fts_keys k
WHERE k.document_id = ?`

export const FTS_CLEAR_KEYS_SQL = 'DELETE FROM documents_fts_keys'

export const FTS_DELETE_UNMAPPED_SQL = `DELETE FROM documents_fts
WHERE rowid NOT IN (
  SELECT MAX(rowid)
  FROM documents_fts
  WHERE document_id IS NOT NULL AND document_id <> ''
  GROUP BY document_id
)`

/**
 * Deferred reconciliation cleanup. Rows left by an old worker are unmapped, so a later soft
 * delete/hide/erase cannot find them by mapped rowid. Joining `documents` lets reconciliation drop
 * those rows once the deploy window has drained, while keeping rows for live visible documents.
 */
export const FTS_PRUNE_INACTIVE_DOCUMENTS_SQL = `DELETE FROM documents_fts
WHERE NOT EXISTS (
  SELECT 1 FROM documents d
  WHERE d.id = documents_fts.document_id
    AND d.deleted_at IS NULL
    AND d.visible = 1
    AND (d.is_current_draft = 1 OR d.is_published = 1)
)`

export const FTS_BACKFILL_KEYS_SQL = `INSERT INTO documents_fts_keys (fts_rowid, document_id)
SELECT MAX(rowid), document_id
FROM documents_fts
WHERE document_id IS NOT NULL AND document_id <> ''
GROUP BY document_id`

/**
 * Atomic fallback cleanup queue. A conditional INSERT into this normal table only produces a row
 * when the indexed mapping health check says cleanup is needed. The trigger runs the unindexed
 * `document_id` DELETE only for those inserted rows, so healthy writes never scan documents_fts.
 * Because the INSERT and the document mutation share one D1 batch transaction, the decision
 * cannot go stale between a preflight query and the batch.
 */
export const FTS_CREATE_CLEANUP_QUEUE_TABLE_SQL = `CREATE TABLE IF NOT EXISTS documents_fts_cleanup_queue (
  document_id TEXT PRIMARY KEY
)`

export const FTS_CREATE_CLEANUP_QUEUE_TRIGGER_SQL = `CREATE TRIGGER IF NOT EXISTS documents_fts_cleanup_queue_delete_fts
AFTER INSERT ON documents_fts_cleanup_queue
BEGIN
  DELETE FROM documents_fts WHERE document_id = NEW.document_id;
  DELETE FROM documents_fts_cleanup_queue WHERE document_id = NEW.document_id;
END`

/** Unconditional fallback cleanup for erase: cover every selected version, even hidden/history. */
export const FTS_QUEUE_CLEANUP_UNCONDITIONAL_SQL =
  'INSERT OR IGNORE INTO documents_fts_cleanup_queue (document_id) VALUES (?)'

/**
 * Single-document conditional cleanup. Queues a row when either:
 *  - a key exists but points at a missing or foreign FTS row (old-worker rewrite), or
 *  - no key exists even though the document is currently indexable (an old worker created the
 *    document/FTS row during the rolling deploy without registering a key).
 *
 * A missing key on a never-indexed row (history version, hidden draft) is legitimate and does not
 * trigger the unindexed document_id fallback. All lookups here are indexed, and the condition is
 * evaluated inside the mutation batch against pre-mutation document liveness.
 */
export const FTS_QUEUE_CLEANUP_CHECK_SQL = `INSERT OR IGNORE INTO documents_fts_cleanup_queue (document_id)
SELECT d.id
FROM documents d
LEFT JOIN documents_fts_keys k ON k.document_id = d.id
LEFT JOIN documents_fts f ON f.rowid = k.fts_rowid
WHERE d.id = ?
  AND d.tenant_id = ?
  AND (
    (k.document_id IS NOT NULL AND (f.rowid IS NULL OR f.document_id IS NOT k.document_id))
    OR (
      k.document_id IS NULL
      AND d.deleted_at IS NULL
      AND d.visible = 1
      AND (d.is_current_draft = 1 OR d.is_published = 1)
    )
  )`

export const FTS_MAPPING_STATE_SQL = `SELECT k.document_id, f.rowid AS mapped_rowid, f.document_id AS mapped_document_id
FROM documents_fts_keys k
LEFT JOIN documents_fts f ON f.rowid = k.fts_rowid
WHERE k.document_id = ?`

export type FtsMappingState = 'healthy' | 'stale' | 'missing'

export interface FtsIndexRow {
  documentId: string
  title: string
  slug: string
  body: string
  typeId: string
  status: string
  createdAt: number
  updatedAt: number
  tenantId: string
  isPublished: boolean
}

export interface FtsWriteOptions {
  /** Brand-new document: it cannot have an old-worker FTS row, so skip the cleanup check. */
  isNew?: boolean
  /** Force the unindexed fallback cleanup (erase covers every version regardless of liveness). */
  cleanupUnmapped?: boolean
}

export interface FtsDeleteOptions extends FtsWriteOptions {
  /** Tenant used by the indexed cleanup check against `documents`. */
  tenantId: string
}

/**
 * Build the atomic fallback cleanup statement. It queues either conditionally (indexed health
 * check evaluated inside the batch) or unconditionally for erase.
 */
function buildSingleCleanupStatement(
  db: D1Database,
  documentId: string,
  tenantId: string,
  options: { isNew?: boolean; cleanupUnmapped?: boolean },
): D1PreparedStatement[] {
  if (options.cleanupUnmapped) {
    return [db.prepare(FTS_QUEUE_CLEANUP_UNCONDITIONAL_SQL).bind(documentId)]
  }
  if (options.isNew) return []
  return [db.prepare(FTS_QUEUE_CLEANUP_CHECK_SQL).bind(documentId, tenantId)]
}

/** Repair a stale key, ensure one exists, delete any prior mapped row, then insert with that rowid. */
export function buildFtsUpsertStatements(
  db: D1Database,
  row: FtsIndexRow,
  options: FtsWriteOptions = {},
): D1PreparedStatement[] {
  const statements: D1PreparedStatement[] = []
  statements.push(...buildSingleCleanupStatement(db, row.documentId, row.tenantId, options))
  statements.push(
    db.prepare(FTS_REPAIR_KEY_SQL).bind(row.documentId),
    db.prepare(FTS_ENSURE_KEY_SQL).bind(row.documentId),
    db.prepare(FTS_DELETE_BY_DOCUMENT_SQL).bind(row.documentId, row.documentId),
    db.prepare(FTS_INSERT_BY_DOCUMENT_SQL).bind(
      row.title,
      row.slug,
      row.body,
      row.typeId,
      row.status,
      row.createdAt,
      row.updatedAt,
      row.tenantId,
      row.isPublished ? 1 : 0,
      row.documentId,
    ),
  )
  return statements
}

/** Remove any old-worker rows, then the mapped FTS row by rowid, then drop its key. */
export function buildFtsDeleteStatements(
  db: D1Database,
  documentId: string,
  options: FtsDeleteOptions,
): D1PreparedStatement[] {
  const statements: D1PreparedStatement[] = []
  statements.push(
    ...buildSingleCleanupStatement(db, documentId, options.tenantId, options),
  )
  statements.push(
    db.prepare(FTS_DELETE_BY_DOCUMENT_SQL).bind(documentId, documentId),
    db.prepare(FTS_DELETE_KEY_BY_DOCUMENT_SQL).bind(documentId),
  )
  return statements
}

/**
 * Bulk-deindex SQL for documents selected by an internal SQL fragment. The fragment must be a
 * SELECT returning document ids (`id`) and may contain placeholders. Each statement references
 * the fragment once through a bound CTE so a 50-root admin delete stays within D1's 100-parameter
 * statement limit.
 *
 * The cleanup statement queues selected ids whose mapping is unhealthy (or every selected id when
 * `cleanupUnmapped` is true for erase). The conditional form takes one extra bind for the tenant
 * predicate on the `documents` health read; the unconditional form takes only the select binds.
 */
export function buildFtsBulkDeleteSql(
  documentIdSelectSql: string,
  options: { cleanupUnmapped?: boolean } = {},
): {
  cleanup: string
  fts: string
  keys: string
} {
  const cte = `WITH selected(id) AS (${documentIdSelectSql})`
  const cleanup = options.cleanupUnmapped
    ? `${cte}
INSERT OR IGNORE INTO documents_fts_cleanup_queue (document_id)
SELECT id FROM selected`
    : `${cte}
INSERT OR IGNORE INTO documents_fts_cleanup_queue (document_id)
SELECT d.id
FROM documents d
JOIN selected s ON s.id = d.id
LEFT JOIN documents_fts_keys k ON k.document_id = d.id
LEFT JOIN documents_fts f ON f.rowid = k.fts_rowid
WHERE d.tenant_id = ?
  AND (
    (k.document_id IS NOT NULL AND (f.rowid IS NULL OR f.document_id IS NOT k.document_id))
    OR (
      k.document_id IS NULL
      AND d.deleted_at IS NULL
      AND d.visible = 1
      AND (d.is_current_draft = 1 OR d.is_published = 1)
    )
  )`
  return {
    cleanup,
    fts: `${cte}
DELETE FROM documents_fts
WHERE rowid IN (
  SELECT k.fts_rowid
  FROM documents_fts_keys k
  WHERE k.document_id IN (SELECT id FROM selected)
)
AND document_id IN (SELECT id FROM selected)`,
    keys: `${cte}
DELETE FROM documents_fts_keys WHERE document_id IN (SELECT id FROM selected)`,
  }
}

/**
 * Build the bulk-deindex statements. The cleanup queue INSERT must execute first (before any
 * liveness UPDATE), then the guarded FTS delete, then the key delete.
 */
export function buildFtsBulkDeleteStatements(
  db: D1Database,
  documentIdSelectSql: string,
  binds: unknown[],
  options: FtsDeleteOptions,
): D1PreparedStatement[] {
  const sql = buildFtsBulkDeleteSql(documentIdSelectSql, {
    cleanupUnmapped: options.cleanupUnmapped,
  })
  const cleanupBinds = options.cleanupUnmapped ? binds : [...binds, options.tenantId]
  return [
    db.prepare(sql.cleanup).bind(...cleanupBinds),
    db.prepare(sql.fts).bind(...binds),
    db.prepare(sql.keys).bind(...binds),
  ]
}

export async function getFtsMappingState(db: D1Database, documentId: string): Promise<FtsMappingState> {
  const row = await db
    .prepare(FTS_MAPPING_STATE_SQL)
    .bind(documentId)
    .first<{ document_id: string; mapped_rowid: number | null; mapped_document_id: string | null }>()
  if (!row) return 'missing'
  return row.mapped_rowid !== null && row.mapped_document_id === documentId ? 'healthy' : 'stale'
}

export interface FtsKeyRebuildOptions {
  createTable?: boolean
  pruneInactiveDocuments?: boolean
}

/** Reconciliation statements: rebuild the key map from live FTS rows, keeping newest only. */
export function buildFtsKeyRebuildStatements(
  db: D1Database,
  options: FtsKeyRebuildOptions = {},
): D1PreparedStatement[] {
  const statements: D1PreparedStatement[] = []
  if (options.createTable) statements.push(db.prepare(FTS_CREATE_KEYS_TABLE_SQL))
  statements.push(db.prepare(FTS_CLEAR_KEYS_SQL))
  if (options.pruneInactiveDocuments) statements.push(db.prepare(FTS_PRUNE_INACTIVE_DOCUMENTS_SQL))
  statements.push(
    db.prepare(FTS_DELETE_UNMAPPED_SQL),
    db.prepare(FTS_BACKFILL_KEYS_SQL),
  )
  return statements
}

/**
 * Atomically rebuild documents_fts_keys from documents_fts, removing duplicate rows and
 * unaddressable ids (and, when requested against a full documents schema, rows whose document is
 * deleted/hidden/historical). Preserves surviving content, rowids, and ranking. Minimal adapters
 * without batch() fall back to sequential execution.
 */
export async function rebuildFtsKeyMap(
  db: D1Database,
  options: FtsKeyRebuildOptions = {},
): Promise<void> {
  const statements = buildFtsKeyRebuildStatements(db, options)
  if (typeof db.batch === 'function') {
    await db.batch(statements)
  } else {
    for (const statement of statements) await statement.run()
  }
}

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

/** Repair a stale key, ensure one exists, delete the prior mapped row, then insert with that rowid. */
export function buildFtsUpsertStatements(db: D1Database, row: FtsIndexRow): D1PreparedStatement[] {
  return [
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
  ]
}

/** Remove a document's FTS row by mapped rowid, then drop its key. Order matters. */
export function buildFtsDeleteStatements(db: D1Database, documentId: string): D1PreparedStatement[] {
  return [
    db.prepare(FTS_DELETE_BY_DOCUMENT_SQL).bind(documentId, documentId),
    db.prepare(FTS_DELETE_KEY_BY_DOCUMENT_SQL).bind(documentId),
  ]
}

/**
 * Bulk-deindex SQL for documents selected by an internal SQL fragment. The fragment must be a
 * SELECT returning document ids and may contain placeholders; each returned statement is bound
 * with the same values (twice for the guarded FTS delete).
 */
export function buildFtsBulkDeleteSql(documentIdSelectSql: string): { fts: string; keys: string } {
  return {
    fts: `DELETE FROM documents_fts
WHERE rowid IN (
  SELECT k.fts_rowid
  FROM documents_fts_keys k
  WHERE k.document_id IN (${documentIdSelectSql})
)
AND document_id IN (${documentIdSelectSql})`,
    keys: `DELETE FROM documents_fts_keys WHERE document_id IN (${documentIdSelectSql})`,
  }
}

/**
 * Build the two bulk-deindex statements. The FTS delete must execute before the key delete.
 * Bind `binds` again for the FTS statement's guard, since the id subquery appears in both.
 */
export function buildFtsBulkDeleteStatements(
  db: D1Database,
  documentIdSelectSql: string,
  binds: unknown[],
): D1PreparedStatement[] {
  const sql = buildFtsBulkDeleteSql(documentIdSelectSql)
  return [
    db.prepare(sql.fts).bind(...binds, ...binds),
    db.prepare(sql.keys).bind(...binds),
  ]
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

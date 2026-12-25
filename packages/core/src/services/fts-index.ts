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

/**
 * Fallback cleanup for an unmapped/stale row left by a pre-mapping worker. Only included when
 * the indexed preflight check below reports that this document has no healthy mapping, so
 * normal writes never scan documents_fts.
 */
export const FTS_CLEANUP_BY_DOCUMENT_SQL =
  'DELETE FROM documents_fts WHERE document_id = ?'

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

/** Indexed health lookup: returns a row only when the key points at the matching FTS row. */
export const FTS_MAPPING_STATE_SQL = `SELECT k.document_id, f.rowid AS mapped_rowid, f.document_id AS mapped_document_id
FROM documents_fts_keys k
LEFT JOIN documents_fts f ON f.rowid = k.fts_rowid
WHERE k.document_id = ?`

/**
 * Single-document delete preflight. Returns needs_cleanup = 1 when either:
 *  - a key exists but points at a missing or foreign FTS row (old-worker rewrite), or
 *  - no key exists even though the document is currently indexable (an old worker created the
 *    document/FTS row during the rolling deploy without registering a key).
 *
 * A missing key on a never-indexed row (history version, hidden draft) is legitimate and does not
 * trigger the document_id fallback scan. All lookups are indexed.
 */
export const FTS_DELETE_CLEANUP_CHECK_SQL = `SELECT (
  EXISTS (
    SELECT 1
    FROM documents_fts_keys k
    LEFT JOIN documents_fts f ON f.rowid = k.fts_rowid
    WHERE k.document_id = ?
      AND (f.rowid IS NULL OR f.document_id IS NOT k.document_id)
  )
  OR (
    NOT EXISTS (SELECT 1 FROM documents_fts_keys k WHERE k.document_id = ?)
    AND EXISTS (
      SELECT 1
      FROM documents d
      WHERE d.id = ?
        AND d.deleted_at IS NULL
        AND d.visible = 1
        AND (d.is_current_draft = 1 OR d.is_published = 1)
    )
  )
) AS needs_cleanup`

/** Indexed cleanup lookup for a known set of document ids (stale keys or missing indexable keys). */
export function buildFtsCleanupDocumentIdsSql(idCount: number): string {
  const placeholders = Array.from({ length: idCount }, () => '?').join(',')
  return `SELECT d.id
FROM documents d
LEFT JOIN documents_fts_keys k ON k.document_id = d.id
LEFT JOIN documents_fts f ON f.rowid = k.fts_rowid
WHERE d.id IN (${placeholders})
  AND (
    (k.document_id IS NOT NULL AND (f.rowid IS NULL OR f.document_id IS NOT k.document_id))
    OR (
      k.document_id IS NULL
      AND d.deleted_at IS NULL
      AND d.visible = 1
      AND (d.is_current_draft = 1 OR d.is_published = 1)
    )
  )`
}

/**
 * Check whether any document selected by an internal id subquery needs fallback cleanup: a stale
 * key mapping or an indexable document whose key is missing. Never-indexed history/hidden rows do
 * not trigger the scan. The subquery must return a single `id` column. Binds are supplied once.
 */
export function buildUnhealthyFtsSelectionSql(documentIdSelectSql: string): string {
  return `SELECT EXISTS (
  SELECT 1
  FROM (${documentIdSelectSql}) selected
  WHERE EXISTS (
    SELECT 1
    FROM documents_fts_keys k
    LEFT JOIN documents_fts f ON f.rowid = k.fts_rowid
    WHERE k.document_id = selected.id
      AND (f.rowid IS NULL OR f.document_id IS NOT k.document_id)
  )
  OR (
    NOT EXISTS (SELECT 1 FROM documents_fts_keys k WHERE k.document_id = selected.id)
    AND EXISTS (
      SELECT 1
      FROM documents d
      WHERE d.id = selected.id
        AND d.deleted_at IS NULL
        AND d.visible = 1
        AND (d.is_current_draft = 1 OR d.is_published = 1)
    )
  )
) AS unhealthy`
}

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
  /** Prepend a document_id fallback delete when an old worker may have left an unmapped row. */
  cleanupUnmapped?: boolean
}

/** Repair a stale key, ensure one exists, delete the prior mapped row, then insert with that rowid. */
export function buildFtsUpsertStatements(
  db: D1Database,
  row: FtsIndexRow,
  options: FtsWriteOptions = {},
): D1PreparedStatement[] {
  const statements: D1PreparedStatement[] = []
  if (options.cleanupUnmapped) {
    statements.push(db.prepare(FTS_CLEANUP_BY_DOCUMENT_SQL).bind(row.documentId))
  }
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

/** Remove a document's FTS row by mapped rowid, then drop its key. Order matters. */
export function buildFtsDeleteStatements(
  db: D1Database,
  documentId: string,
  options: FtsWriteOptions = {},
): D1PreparedStatement[] {
  const statements: D1PreparedStatement[] = []
  if (options.cleanupUnmapped) {
    statements.push(db.prepare(FTS_CLEANUP_BY_DOCUMENT_SQL).bind(documentId))
  }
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
 */
export function buildFtsBulkDeleteSql(documentIdSelectSql: string): {
  cleanup: string
  fts: string
  keys: string
} {
  const cte = `WITH selected(id) AS (${documentIdSelectSql})`
  return {
    cleanup: `${cte}
DELETE FROM documents_fts
WHERE document_id IN (SELECT id FROM selected)`,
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
 * Build the bulk-deindex statements. The optional cleanup statement must execute first, then the
 * guarded FTS delete, then the key delete. Every statement binds `binds` exactly once.
 */
export function buildFtsBulkDeleteStatements(
  db: D1Database,
  documentIdSelectSql: string,
  binds: unknown[],
  options: FtsWriteOptions = {},
): D1PreparedStatement[] {
  const sql = buildFtsBulkDeleteSql(documentIdSelectSql)
  const statements: D1PreparedStatement[] = []
  if (options.cleanupUnmapped) {
    statements.push(db.prepare(sql.cleanup).bind(...binds))
  }
  statements.push(
    db.prepare(sql.fts).bind(...binds),
    db.prepare(sql.keys).bind(...binds),
  )
  return statements
}

export async function getFtsMappingState(db: D1Database, documentId: string): Promise<FtsMappingState> {
  const row = await db
    .prepare(FTS_MAPPING_STATE_SQL)
    .bind(documentId)
    .first<{ document_id: string; mapped_rowid: number | null; mapped_document_id: string | null }>()
  if (!row) return 'missing'
  return row.mapped_rowid !== null && row.mapped_document_id === documentId ? 'healthy' : 'stale'
}

/** True when deleting this document should also run the guarded document_id fallback delete. */
export async function getFtsDeleteCleanupNeeded(
  db: D1Database,
  documentId: string,
): Promise<boolean> {
  const row = await db
    .prepare(FTS_DELETE_CLEANUP_CHECK_SQL)
    .bind(documentId, documentId, documentId)
    .first<{ needs_cleanup: number }>()
  return !!row?.needs_cleanup
}

/**
 * Return the subset of ids that need the guarded fallback delete: stale keys, or missing keys on
 * currently indexable documents. Used by erase to preflight a root's versions in one read per
 * chunk rather than querying per id.
 */
export async function findFtsCleanupDocumentIds(
  db: D1Database,
  documentIds: string[],
): Promise<Set<string>> {
  const cleanup = new Set<string>()
  const unique = [...new Set(documentIds)].filter(Boolean)
  for (let i = 0; i < unique.length; i += 80) {
    const chunk = unique.slice(i, i + 80)
    const result = await db
      .prepare(buildFtsCleanupDocumentIdsSql(chunk.length))
      .bind(...chunk)
      .all<{ id: string }>()
    for (const row of result.results ?? []) cleanup.add(row.id)
  }
  return cleanup
}

/** True when any selected document has no healthy key/FTS row pair. */
export async function ftsBulkSelectionNeedsCleanup(
  db: D1Database,
  documentIdSelectSql: string,
  binds: unknown[],
): Promise<boolean> {
  const row = await db
    .prepare(buildUnhealthyFtsSelectionSql(documentIdSelectSql))
    .bind(...binds)
    .first<{ unhealthy: number }>()
  return !!row?.unhealthy
}

/**
 * Preflight the selected documents with indexed lookups, then build the bulk deindex statements
 * with a guarded fallback cleanup only when an old worker left an unhealthy mapping behind.
 */
export async function prepareFtsBulkDeleteStatements(
  db: D1Database,
  documentIdSelectSql: string,
  binds: unknown[],
  options: FtsWriteOptions = {},
): Promise<D1PreparedStatement[]> {
  const cleanupUnmapped =
    options.cleanupUnmapped ??
    (await ftsBulkSelectionNeedsCleanup(db, documentIdSelectSql, binds))
  return buildFtsBulkDeleteStatements(db, documentIdSelectSql, binds, { cleanupUnmapped })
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

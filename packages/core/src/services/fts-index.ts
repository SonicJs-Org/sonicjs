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

export const FTS_ENSURE_KEY_SQL =
  'INSERT INTO documents_fts_keys (document_id) VALUES (?) ON CONFLICT(document_id) DO NOTHING'

export const FTS_DELETE_BY_DOCUMENT_SQL = `DELETE FROM documents_fts
WHERE rowid = (SELECT k.fts_rowid FROM documents_fts_keys k WHERE k.document_id = ?)`

export const FTS_DELETE_KEY_BY_DOCUMENT_SQL =
  'DELETE FROM documents_fts_keys WHERE document_id = ?'

export const FTS_INSERT_BY_DOCUMENT_SQL = `INSERT INTO documents_fts (
  rowid, title, slug, body, document_id, type_id, status, created_at, updated_at, tenant_id, is_published
)
SELECT k.fts_rowid, ?, ?, ?, k.document_id, ?, ?, ?, ?, ?, ?
FROM documents_fts_keys k
WHERE k.document_id = ?`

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

/** Ensure the key, delete the prior FTS row by its mapped rowid, then insert with that rowid. */
export function buildFtsUpsertStatements(db: D1Database, row: FtsIndexRow): D1PreparedStatement[] {
  return [
    db.prepare(FTS_ENSURE_KEY_SQL).bind(row.documentId),
    db.prepare(FTS_DELETE_BY_DOCUMENT_SQL).bind(row.documentId),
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
    db.prepare(FTS_DELETE_BY_DOCUMENT_SQL).bind(documentId),
    db.prepare(FTS_DELETE_KEY_BY_DOCUMENT_SQL).bind(documentId),
  ]
}

/**
 * Bulk-deindex SQL for documents selected by an internal SQL fragment. The fragment must be a
 * SELECT returning document ids and may contain placeholders; each returned statement is bound
 * with the same values.
 */
export function buildFtsBulkDeleteSql(documentIdSelectSql: string): { fts: string; keys: string } {
  return {
    fts: `DELETE FROM documents_fts
WHERE rowid IN (
  SELECT k.fts_rowid
  FROM documents_fts_keys k
  WHERE k.document_id IN (${documentIdSelectSql})
)`,
    keys: `DELETE FROM documents_fts_keys WHERE document_id IN (${documentIdSelectSql})`,
  }
}

/**
 * Build the two bulk-deindex statements. The FTS delete must execute before the key delete.
 * Bind `binds` again for each statement, since the id subquery appears in both.
 */
export function buildFtsBulkDeleteStatements(
  db: D1Database,
  documentIdSelectSql: string,
  binds: unknown[],
): D1PreparedStatement[] {
  const sql = buildFtsBulkDeleteSql(documentIdSelectSql)
  return [
    db.prepare(sql.fts).bind(...binds),
    db.prepare(sql.keys).bind(...binds),
  ]
}

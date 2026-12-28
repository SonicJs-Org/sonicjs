// @ts-nocheck
// Regression coverage for indexed FTS5 rowid updates (migration 0010): every document write must
// address documents_fts by rowid through documents_fts_keys instead of scanning on UNINDEXED
// document_id. Includes the real migration, lifecycle writes, self-heal, and query-plan guards.
import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import Database from 'better-sqlite3'
import { readFileSync, readdirSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import { createTestD1 } from '../utils/d1-sqlite'
import { DocumentsService } from '../../services/documents'
import { DocumentProjection } from '../../services/document-projection'
import { MigrationService } from '../../services/migrations'
import {
  FTS_DELETE_BY_DOCUMENT_SQL,
  FTS_INSERT_BY_DOCUMENT_SQL,
  FTS_ENSURE_KEY_SQL,
  FTS_REPAIR_KEY_SQL,
  FTS_MAPPING_STATE_SQL,
  FTS_QUEUE_CLEANUP_CHECK_SQL,
  FTS_QUEUE_CLEANUP_UPSERT_CHECK_SQL,
  FTS_REINDEX_CLEANUP_SQL,
  buildFtsUpsertStatements,
  buildFtsBulkDeleteSql,
  buildFtsBulkDeleteStatements,
  buildFtsEraseStatements,
} from '../../services/fts-index'

const MIGRATIONS_DIR = join(dirname(fileURLToPath(import.meta.url)), '../../../migrations')
const FTS_FIELDS = [{ name: 'body', kind: 'fulltext' }]

function svc(db, versioning = false, tenantId = 'default') {
  return new DocumentsService(db, {
    queryableFields: FTS_FIELDS,
    tenantId,
    typeSchemaVersion: 1,
    versioning,
  })
}

function search(db, q) {
  return db.raw.prepare('SELECT document_id FROM documents_fts WHERE documents_fts MATCH ?').all(q).map((r) => r.document_id)
}

function ftsKey(db, documentId) {
  return db.raw
    .prepare(
      `SELECT k.fts_rowid, k.document_id, f.rowid AS fts_rowid_actual
       FROM documents_fts_keys k
       JOIN documents_fts f ON f.rowid = k.fts_rowid
       WHERE k.document_id = ?`,
    )
    .get(documentId)
}

function assertFtsKeyInvariant(db) {
  const ftsRows = db.raw
    .prepare(
      `SELECT f.rowid, f.document_id, k.fts_rowid AS mapped_rowid, k.document_id AS mapped_document_id
       FROM documents_fts f
       LEFT JOIN documents_fts_keys k ON k.fts_rowid = f.rowid`,
    )
    .all()
  for (const row of ftsRows) {
    expect(row.mapped_rowid, `unmapped FTS rowid ${row.rowid}`).toBe(row.rowid)
    expect(row.mapped_document_id, `FTS row ${row.rowid} maps to another document`).toBe(row.document_id)
  }

  const keyRows = db.raw
    .prepare(
      `SELECT k.fts_rowid, k.document_id, f.rowid AS present_rowid
       FROM documents_fts_keys k
       LEFT JOIN documents_fts f ON f.rowid = k.fts_rowid`,
    )
    .all()
  for (const row of keyRows) {
    expect(row.present_rowid, `stale key ${row.fts_rowid} for ${row.document_id}`).toBe(row.fts_rowid)
  }

  const duplicates = db.raw
    .prepare('SELECT document_id FROM documents_fts GROUP BY document_id HAVING COUNT(*) > 1')
    .all()
  expect(duplicates).toEqual([])
}

function explain(db, sql, binds = []) {
  return db.raw.prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...binds).map((r) => r.detail)
}

function insertDocumentRow(raw, id, opts = {}) {
  const published = opts.published ?? 0
  raw
    .prepare(
      `INSERT INTO documents
         (id, root_id, type_id, version_of_id, version_number, is_current_draft, is_published, status, slug, title, visible, deleted_at, tenant_id)
       VALUES (?, ?, 'article', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      id,
      opts.rootId ?? id,
      opts.versionOfId ?? null,
      opts.versionNumber ?? 1,
      opts.currentDraft ?? 1,
      published,
      published ? 'published' : 'draft',
      opts.slug ?? id,
      opts.title ?? id,
      opts.visible ?? 1,
      opts.deletedAt ?? null,
      opts.tenantId ?? 'default',
    )
}

// Reproduce a pre-mapping worker rewrite: it deletes by unindexed document_id and inserts a fresh
// FTS row at a different auto rowid without touching documents_fts_keys.
function simulateOldWorkerRewrite(db, documentId, row) {
  const staleRowid = ftsKey(db, documentId)?.fts_rowid ?? 0
  db.raw.prepare('DELETE FROM documents_fts WHERE document_id = ?').run(documentId)
  const maxRowid = Number(db.raw.prepare('SELECT COALESCE(MAX(rowid), 0) AS n FROM documents_fts').get().n)
  return insertFts(db.raw, { ...row, document_id: documentId }, Math.max(maxRowid + 1, staleRowid + 1))
}

function legacySchemaRaw() {
  const raw = new Database(':memory:')
  const legacyMigrations = readdirSync(MIGRATIONS_DIR)
    .filter((file) => {
      const match = file.match(/^(\d+)_/)
      return match && Number(match[1]) < 10
    })
    .sort()
  for (const file of legacyMigrations) {
    raw.exec(readFileSync(join(MIGRATIONS_DIR, file), 'utf8'))
  }
  return raw
}

function insertFts(raw, row, explicitRowid) {
  const values = [
    row.title,
    row.slug,
    row.body,
    row.document_id,
    row.type_id ?? 'article',
    row.status ?? 'published',
    row.created_at ?? 100,
    row.updated_at ?? 200,
    row.tenant_id ?? 'default',
    row.is_published ?? 1,
  ]
  if (explicitRowid != null) {
    raw
      .prepare(
        `INSERT INTO documents_fts
         (rowid, title, slug, body, document_id, type_id, status, created_at, updated_at, tenant_id, is_published)
         VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
      )
      .run(explicitRowid, ...values)
    return explicitRowid
  }
  const info = raw
    .prepare(
      `INSERT INTO documents_fts
       (title, slug, body, document_id, type_id, status, created_at, updated_at, tenant_id, is_published)
       VALUES (?,?,?,?,?,?,?,?,?,?)`,
    )
    .run(...values)
  return Number(info.lastInsertRowid)
}

describe('documents_fts rowid mapping (migration 0010) — real SQLite', () => {
  describe('migration', () => {
    it('adopts existing rowids, preserves content/ranking, and is idempotent', () => {
      const raw = legacySchemaRaw()
      try {
        const a = insertFts(raw, { title: 'Coffee Guide', slug: 'coffee', body: 'coffee beans and espresso', document_id: 'doc-a' })
        const b = insertFts(raw, { title: 'Tea Guide', slug: 'tea', body: 'green tea leaves', document_id: 'doc-b' })

        const baselineRows = raw
          .prepare('SELECT rowid, title, slug, body, document_id, type_id, status, created_at, updated_at, tenant_id, is_published FROM documents_fts ORDER BY rowid')
          .all()
        const rankingSql = `SELECT document_id, bm25(documents_fts, 5, 2, 1, 0, 0, 0, 0, 0, 0, 0) AS score
                            FROM documents_fts WHERE documents_fts MATCH ? ORDER BY score, document_id`
        const baselineRanking = raw.prepare(rankingSql).all('guide OR coffee OR tea')

        const migrationSql = readFileSync(join(MIGRATIONS_DIR, '0010_documents_fts_keys.sql'), 'utf8')
        raw.exec(migrationSql)

        expect(raw.prepare('SELECT fts_rowid, document_id FROM documents_fts_keys ORDER BY fts_rowid').all()).toEqual([
          { fts_rowid: a, document_id: 'doc-a' },
          { fts_rowid: b, document_id: 'doc-b' },
        ])
        expect(
          raw.prepare('SELECT rowid, title, slug, body, document_id, type_id, status, created_at, updated_at, tenant_id, is_published FROM documents_fts ORDER BY rowid').all(),
        ).toEqual(baselineRows)
        expect(raw.prepare(rankingSql).all('guide OR coffee OR tea')).toEqual(baselineRanking)

        // Re-running must be a no-op (same keys, rows, content).
        raw.exec(migrationSql)
        expect(raw.prepare('SELECT fts_rowid, document_id FROM documents_fts_keys ORDER BY fts_rowid').all()).toEqual([
          { fts_rowid: a, document_id: 'doc-a' },
          { fts_rowid: b, document_id: 'doc-b' },
        ])
        expect(raw.prepare('SELECT COUNT(*) n FROM documents_fts').get().n).toBe(2)
      } finally {
        raw.close()
      }
    })

    it('rebuilds stale keys from current FTS rows before deleting unmapped duplicates', () => {
      const raw = legacySchemaRaw()
      try {
        const older = insertFts(raw, { title: 'Old', slug: 'dup', body: 'obsolete walrus', document_id: 'dup-doc' })
        const newest = insertFts(raw, { title: 'New', slug: 'dup', body: 'current penguin', document_id: 'dup-doc' })
        // Simulate an existing key pointing at the older row (for example a key table left behind
        // before an old worker rewrote the row). The migration must rebuild keys from MAX(rowid)
        // first so the cleanup delete does not remove the valid newest row.
        raw.exec(`CREATE TABLE documents_fts_keys (
          fts_rowid INTEGER PRIMARY KEY,
          document_id TEXT NOT NULL UNIQUE
        )`)
        raw.prepare('INSERT INTO documents_fts_keys (fts_rowid, document_id) VALUES (?, ?)').run(older, 'dup-doc')

        raw.exec(readFileSync(join(MIGRATIONS_DIR, '0010_documents_fts_keys.sql'), 'utf8'))

        expect(raw.prepare('SELECT fts_rowid, document_id FROM documents_fts_keys').all()).toEqual([
          { fts_rowid: newest, document_id: 'dup-doc' },
        ])
        expect(raw.prepare('SELECT rowid, body FROM documents_fts').all()).toEqual([
          { rowid: newest, body: 'current penguin' },
        ])
        expect(raw.prepare('SELECT document_id FROM documents_fts WHERE documents_fts MATCH ?').all('walrus')).toEqual([])
      } finally {
        raw.close()
      }
    })

    it('keeps only the newest FTS row for duplicate document_ids and drops unaddressable rows', () => {
      const raw = legacySchemaRaw()
      try {
        const older = insertFts(raw, { title: 'Old', slug: 'dup', body: 'obsolete walrus', document_id: 'dup-doc' })
        const newest = insertFts(raw, { title: 'New', slug: 'dup', body: 'current penguin', document_id: 'dup-doc' })
        insertFts(raw, { title: 'No id', slug: 'none', body: 'orphan', document_id: null })
        insertFts(raw, { title: 'Empty id', slug: 'empty', body: 'another orphan', document_id: '' })

        raw.exec(readFileSync(join(MIGRATIONS_DIR, '0010_documents_fts_keys.sql'), 'utf8'))

        expect(raw.prepare('SELECT fts_rowid, document_id FROM documents_fts_keys').all()).toEqual([
          { fts_rowid: newest, document_id: 'dup-doc' },
        ])
        const fts = raw.prepare('SELECT rowid, title, body FROM documents_fts').all()
        expect(fts).toEqual([{ rowid: newest, title: 'New', body: 'current penguin' }])
        expect(fts.some((r) => r.rowid === older)).toBe(false)
        expect(raw.prepare('SELECT document_id FROM documents_fts WHERE documents_fts MATCH ?').all('penguin')).toEqual([
          { document_id: 'dup-doc' },
        ])
        expect(raw.prepare('SELECT document_id FROM documents_fts WHERE documents_fts MATCH ?').all('walrus')).toEqual([])
      } finally {
        raw.close()
      }
    })
  })

  describe('write lifecycle', () => {
    let db

    beforeEach(() => {
      db = createTestD1()
      db.raw
        .prepare(
          `INSERT INTO document_types (id,name,display_name,schema,queryable_fields,settings,source,schema_version,is_system,is_active,created_at,updated_at)
           VALUES ('article','article','Article','{}','[]','{}','system',1,1,1,1,1)`,
        )
        .run()
    })
    afterEach(() => db.close())

    it('create and in-place update keep one key/row with a stable rowid', async () => {
      const s = svc(db, false)
      const doc = await s.create({ typeId: 'article', tenantId: 'default', title: 'T', data: { body: 'original walrus' } }, 'u1')
      const createdKey = ftsKey(db, doc.id)
      expect(createdKey).toBeTruthy()
      expect(search(db, 'walrus')).toEqual([doc.id])
      assertFtsKeyInvariant(db)

      await s.saveDraft(doc.rootId, { data: { body: 'revised penguin' } }, 'u1')
      const updatedKey = ftsKey(db, doc.id)
      expect(updatedKey.fts_rowid).toBe(createdKey.fts_rowid)
      expect(search(db, 'walrus')).toEqual([])
      expect(search(db, 'penguin')).toEqual([doc.id])
      assertFtsKeyInvariant(db)
    })

    it('publish, unpublish and idempotent reindex preserve the mapped rowid', async () => {
      const s = svc(db)
      const doc = await s.create({ typeId: 'article', tenantId: 'default', title: 'P', data: { body: 'telescope content' } }, 'u1')
      const rowid = ftsKey(db, doc.id).fts_rowid

      await s.publish(doc.id, 'u1')
      expect(ftsKey(db, doc.id).fts_rowid).toBe(rowid)
      expect(db.raw.prepare('SELECT is_published FROM documents_fts WHERE rowid = ?').get(rowid).is_published).toBe(1)
      assertFtsKeyInvariant(db)

      await s.unpublish(doc.id)
      expect(ftsKey(db, doc.id).fts_rowid).toBe(rowid)
      expect(db.raw.prepare('SELECT is_published FROM documents_fts WHERE rowid = ?').get(rowid).is_published).toBe(0)

      await new DocumentProjection(db).reindexType('article', 'default', FTS_FIELDS)
      await new DocumentProjection(db).reindexType('article', 'default', FTS_FIELDS)
      expect(ftsKey(db, doc.id).fts_rowid).toBe(rowid)
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id = ?').get(doc.id).n).toBe(1)
      assertFtsKeyInvariant(db)
    })

    it('versioned saveDraft moves the mapping to the new draft and removes the old one', async () => {
      const s = svc(db, true)
      const doc = await s.create({ typeId: 'article', tenantId: 'default', title: 'T', data: { body: 'original aardvark' } }, 'u1')
      const draft = await s.saveDraft(doc.rootId, { data: { body: 'revised meerkat' } }, 'u1')

      expect(ftsKey(db, doc.id)).toBeUndefined()
      expect(ftsKey(db, draft.id)).toBeTruthy()
      expect(search(db, 'aardvark')).toEqual([])
      expect(search(db, 'meerkat')).toEqual([draft.id])
      assertFtsKeyInvariant(db)
    })

    it('hidden documents have no FTS row or mapping', async () => {
      const doc = await svc(db).create(
        { typeId: 'article', tenantId: 'default', title: 'H', visible: false, data: { body: 'hidden zebra' } },
        'u1',
      )
      expect(search(db, 'zebra')).toEqual([])
      expect(ftsKey(db, doc.id)).toBeUndefined()
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_keys WHERE document_id = ?').get(doc.id).n).toBe(0)
      assertFtsKeyInvariant(db)
    })

    it('soft delete removes both the FTS row and its key', async () => {
      const s = svc(db)
      const doc = await s.create({ typeId: 'article', tenantId: 'default', title: 'D', data: { body: 'mongoose facts' } }, 'u1')
      expect(ftsKey(db, doc.id)).toBeTruthy()

      await s.softDelete(doc.id)

      expect(search(db, 'mongoose')).toEqual([])
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id = ?').get(doc.id).n).toBe(0)
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_keys WHERE document_id = ?').get(doc.id).n).toBe(0)
      assertFtsKeyInvariant(db)
    })

    it('soft delete is tenant-owned and cannot remove another tenant FTS row or key', async () => {
      const other = svc(db, false, 'other')
      const doc = await other.create(
        { typeId: 'article', tenantId: 'other', title: 'Other Tenant', data: { body: 'other tenant mongoose' } },
        'u1',
      )

      await svc(db, false, 'default').softDelete(doc.id)

      expect(search(db, 'mongoose')).toEqual([doc.id])
      expect(ftsKey(db, doc.id)).toBeTruthy()
      expect(db.raw.prepare('SELECT deleted_at FROM documents WHERE id = ?').get(doc.id).deleted_at).toBeNull()

      await other.softDelete(doc.id)
      expect(search(db, 'mongoose')).toEqual([])
      expect(ftsKey(db, doc.id)).toBeUndefined()
      assertFtsKeyInvariant(db)
    })

    it('erase removes FTS rows and keys for every version of the root', async () => {
      const s = svc(db, true)
      const doc = await s.create({ typeId: 'article', tenantId: 'default', title: 'E', data: { body: 'erasable octopus' } }, 'u1')
      const draft = await s.saveDraft(doc.rootId, { data: { body: 'erasable cuttlefish' } }, 'u1')
      expect(ftsKey(db, draft.id)).toBeTruthy()

      await s.erase(doc.rootId, 'default')

      expect(search(db, 'octopus')).toEqual([])
      expect(search(db, 'cuttlefish')).toEqual([])
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_keys').get().n).toBe(0)
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts').get().n).toBe(0)
      assertFtsKeyInvariant(db)
    })

    it('ensureSchemaCompatibility backfills a missing mapping from existing FTS content', async () => {
      const doc = await svc(db).create(
        { typeId: 'article', tenantId: 'default', title: 'Backfill', data: { body: 'pangolin prose' } },
        'u1',
      )
      const before = ftsKey(db, doc.id)
      db.raw.prepare('DROP TABLE documents_fts_keys').run()
      expect(search(db, 'pangolin')).toEqual([doc.id])

      await new MigrationService(db).ensureSchemaCompatibility()

      const after = ftsKey(db, doc.id)
      expect(after.fts_rowid).toBe(before.fts_rowid)
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id = ?').get(doc.id).n).toBe(1)
      assertFtsKeyInvariant(db)
    })
  })

  describe('rolling-deploy compatibility', () => {
    let db

    beforeEach(() => {
      db = createTestD1()
      db.raw
        .prepare(
          `INSERT INTO document_types (id,name,display_name,schema,queryable_fields,settings,source,schema_version,is_system,is_active,created_at,updated_at)
           VALUES ('article','article','Article','{}','[]','{}','system',1,1,1,1,1)`,
        )
        .run()
    })
    afterEach(() => db.close())

    it('old-worker unmapped insert is cleaned up immediately without leaving stale content', async () => {
      insertDocumentRow(db.raw, 'old-worker-doc')
      insertFts(db.raw, {
        title: 'Old Worker',
        slug: 'old-worker',
        body: 'stale walrus',
        document_id: 'old-worker-doc',
      })

      await db.batch(
        buildFtsUpsertStatements(
          db,
          {
            documentId: 'old-worker-doc',
            title: 'New Worker',
            slug: 'new-worker',
            body: 'fresh penguin',
            typeId: 'article',
            status: 'draft',
            createdAt: 10,
            updatedAt: 20,
            tenantId: 'default',
            isPublished: false,
          },
        ),
      )

      const key = ftsKey(db, 'old-worker-doc')
      expect(search(db, 'walrus')).toEqual([])
      expect(search(db, 'penguin')).toEqual(['old-worker-doc'])
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id = ?').get('old-worker-doc').n).toBe(1)
      assertFtsKeyInvariant(db)
      expect(key).toBeTruthy()
      // The trigger empties the cleanup queue so healthy paths never accumulate rows.
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_cleanup_queue').get().n).toBe(0)
    })

    it('new update repairs a key left stale by an old worker and preserves other documents', async () => {
      const s = svc(db, false)
      const a = await s.create({ typeId: 'article', tenantId: 'default', title: 'A', data: { body: 'alpha document' } }, 'u1')
      const b = await s.create({ typeId: 'article', tenantId: 'default', title: 'B', data: { body: 'bravo document' } }, 'u1')
      const bKey = ftsKey(db, b.id).fts_rowid
      const staleKeyRowid = db.raw
        .prepare('SELECT fts_rowid FROM documents_fts_keys WHERE document_id = ?')
        .get(a.id).fts_rowid

      // Simulate an old 3.0.1 worker rewriting non-max row A without touching the key table.
      db.raw.prepare('DELETE FROM documents_fts WHERE document_id = ?').run(a.id)
      const oldWorkerRowid = insertFts(db.raw, {
        title: 'A old worker',
        slug: 'a',
        body: 'old worker charlie',
        document_id: a.id,
      })
      expect(oldWorkerRowid).toBeGreaterThan(bKey)

      await s.saveDraft(a.rootId, { data: { body: 'new worker delta' } }, 'u1')

      expect(ftsKey(db, b.id).fts_rowid).toBe(bKey)
      const repairedKey = ftsKey(db, a.id)
      expect(repairedKey).toBeTruthy()
      // The repaired key points at A's new FTS row, not the stale/old-worker rowids.
      expect(repairedKey.fts_rowid).not.toBe(staleKeyRowid)
      expect(repairedKey.fts_rowid).toBeGreaterThan(bKey)
      expect(
        db.raw
          .prepare('SELECT document_id, body FROM documents_fts WHERE rowid = ?')
          .get(repairedKey.fts_rowid),
      ).toEqual({ document_id: a.id, body: 'new worker delta' })
      // The indexed preflight sees the stale key and removes the old-worker row immediately.
      expect(search(db, 'charlie')).toEqual([])
      expect(search(db, 'delta')).toEqual([a.id])
      expect(search(db, 'bravo')).toEqual([b.id])
      assertFtsKeyInvariant(db)

      await new MigrationService(db).reconcileFtsKeys()
      expect(search(db, 'charlie')).toEqual([])
      expect(search(db, 'delta')).toEqual([a.id])
      expect(search(db, 'bravo')).toEqual([b.id])
      assertFtsKeyInvariant(db)
    })

    it('a stale key pointing at another document never deletes that document on upsert or delete', async () => {
      const s = svc(db, false)
      const a = await s.create({ typeId: 'article', tenantId: 'default', title: 'A', data: { body: 'original a' } }, 'u1')
      insertDocumentRow(db.raw, 'other-doc')
      insertDocumentRow(db.raw, 'protected-doc')
      const mappedRowid = ftsKey(db, a.id).fts_rowid

      // Replace the FTS row at A's mapped rowid with another document's row.
      db.raw.prepare('DELETE FROM documents_fts WHERE rowid = ?').run(mappedRowid)
      insertFts(
        db.raw,
        { title: 'Other', slug: 'other', body: 'stranger content', document_id: 'other-doc' },
        mappedRowid,
      )

      await s.saveDraft(a.rootId, { data: { body: 'revised a' } }, 'u1')

      expect(search(db, 'stranger')).toEqual(['other-doc'])
      expect(search(db, 'revised')).toEqual([a.id])
      expect(ftsKey(db, a.id).fts_rowid).not.toBe(mappedRowid)

      await new MigrationService(db).reconcileFtsKeys()
      expect(search(db, 'stranger')).toEqual(['other-doc'])
      expect(search(db, 'revised')).toEqual([a.id])
      assertFtsKeyInvariant(db)

      // Delete guard: point A's key at another live row again, then delete A.
      const aRowid = ftsKey(db, a.id).fts_rowid
      db.raw.prepare('DELETE FROM documents_fts WHERE rowid = ?').run(aRowid)
      insertFts(
        db.raw,
        { title: 'Other two', slug: 'other-two', body: 'protected content', document_id: 'protected-doc' },
        aRowid,
      )
      await s.softDelete(a.id)

      expect(search(db, 'protected')).toEqual(['protected-doc'])
      expect(ftsKey(db, a.id)).toBeUndefined()
      await new MigrationService(db).reconcileFtsKeys()
      expect(search(db, 'protected')).toEqual(['protected-doc'])
      assertFtsKeyInvariant(db)
    })

    it('reconciliation removes old-worker rows for documents soft-deleted before reconciliation', async () => {
      const s = svc(db, false)
      const doc = await s.create(
        { typeId: 'article', tenantId: 'default', title: 'Ghost', data: { body: 'ghost ship' } },
        'u1',
      )
      // Old worker rewrites the FTS row without touching documents_fts_keys; the mapped key is
      // left pointing at the deleted old rowid.
      simulateOldWorkerRewrite(db, doc.id, { title: 'Old Ghost', slug: 'ghost', body: 'ghost ship' })

      await s.softDelete(doc.id)

      // The stale-key preflight adds the guarded fallback delete in the same batch.
      expect(search(db, 'ghost')).toEqual([])
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id = ?').get(doc.id).n).toBe(0)
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_keys WHERE document_id = ?').get(doc.id).n).toBe(0)
      expect(ftsKey(db, doc.id)).toBeUndefined()
      assertFtsKeyInvariant(db)

      await new MigrationService(db).reconcileFtsKeys()
      expect(search(db, 'ghost')).toEqual([])
      assertFtsKeyInvariant(db)
    })

    it('reconciliation removes old-worker rows for newly hidden documents', async () => {
      const s = svc(db, false)
      const doc = await s.create(
        { typeId: 'article', tenantId: 'default', title: 'Hawk', data: { body: 'hidden hawk' } },
        'u1',
      )
      simulateOldWorkerRewrite(db, doc.id, { title: 'Old Hawk', slug: 'hawk', body: 'hidden hawk' })

      await s.saveDraft(doc.rootId, { visible: false, data: { body: 'folded thrush' } }, 'u1')

      expect(search(db, 'hawk')).toEqual([])
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id = ?').get(doc.id).n).toBe(0)
      expect(ftsKey(db, doc.id)).toBeUndefined()
      assertFtsKeyInvariant(db)

      await new MigrationService(db).reconcileFtsKeys()
      expect(search(db, 'hawk')).toEqual([])
      assertFtsKeyInvariant(db)
    })

    it('reconciliation removes old-worker rows for hard-erased documents', async () => {
      const s = svc(db, false)
      const doc = await s.create(
        { typeId: 'article', tenantId: 'default', title: 'Erased', data: { body: 'erased lynx' } },
        'u1',
      )
      simulateOldWorkerRewrite(db, doc.id, { title: 'Old Lynx', slug: 'lynx', body: 'erased lynx' })

      await s.erase(doc.rootId, 'default')

      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents WHERE id = ?').get(doc.id).n).toBe(0)
      expect(search(db, 'lynx')).toEqual([])
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id = ?').get(doc.id).n).toBe(0)
      assertFtsKeyInvariant(db)

      await new MigrationService(db).reconcileFtsKeys()
      expect(search(db, 'lynx')).toEqual([])
      assertFtsKeyInvariant(db)
    })

    it('bulk delete immediately removes old-worker stale rows for selected roots and keeps others', async () => {
      const s = svc(db, false)
      const selected = await s.create(
        { typeId: 'article', tenantId: 'default', title: 'Selected', data: { body: 'selected old row' } },
        'u1',
      )
      const control = await s.create(
        { typeId: 'article', tenantId: 'default', title: 'Control', data: { body: 'control penguin' } },
        'u1',
      )
      simulateOldWorkerRewrite(db, selected.id, {
        title: 'Old Selected',
        slug: 'selected',
        body: 'selected stale row',
      })

      const statements = buildFtsBulkDeleteStatements(
        db,
        'SELECT id FROM documents WHERE root_id = ? AND tenant_id = ?',
        [selected.rootId, 'default'],
        { tenantId: 'default' },
      )
      await db.batch(statements)

      expect(search(db, 'selected')).toEqual([])
      expect(search(db, 'control')).toEqual([control.id])
      expect(ftsKey(db, selected.id)).toBeUndefined()
      expect(ftsKey(db, control.id)).toBeTruthy()
      assertFtsKeyInvariant(db)
    })

    it('soft delete immediately removes an old-worker-created row that has no key', async () => {
      insertDocumentRow(db.raw, 'old-created', { title: 'Old Created' })
      insertFts(db.raw, {
        title: 'Old Created',
        slug: 'old-created',
        body: 'unmapped badger',
        document_id: 'old-created',
      })
      await svc(db, false).softDelete('old-created')

      expect(search(db, 'badger')).toEqual([])
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id = ?').get('old-created').n).toBe(0)
      assertFtsKeyInvariant(db)
    })

    it('soft delete retry cleans an already-deleted unmapped old-worker row', async () => {
      insertDocumentRow(db.raw, 'deleted-unmapped-bulk', {
        rootId: 'deleted-unmapped-root',
        title: 'Deleted Bulk',
        published: 1,
        deletedAt: 100,
      })
      insertFts(db.raw, {
        title: 'Deleted Bulk',
        slug: 'deleted-bulk',
        body: 'deleted retry quagga',
        document_id: 'deleted-unmapped-bulk',
      })
      insertDocumentRow(db.raw, 'deleted-unmapped-single', {
        title: 'Deleted Single',
        published: 1,
        deletedAt: 100,
      })
      insertFts(db.raw, {
        title: 'Deleted Single',
        slug: 'deleted-single',
        body: 'deleted retry oryx',
        document_id: 'deleted-unmapped-single',
      })

      await db.batch(
        buildFtsBulkDeleteStatements(
          db,
          'SELECT id FROM documents WHERE root_id = ? AND tenant_id = ?',
          ['deleted-unmapped-root', 'default'],
          { tenantId: 'default' },
        ),
      )
      await svc(db, false).softDelete('deleted-unmapped-single')

      expect(search(db, 'quagga')).toEqual([])
      expect(search(db, 'oryx')).toEqual([])
      assertFtsKeyInvariant(db)
    })

    it('publish transition cleans an old-worker row left on an inactive history row', async () => {
      insertDocumentRow(db.raw, 'history-publish', {
        title: 'History To Publish',
        currentDraft: 0,
        published: 0,
        visible: 1,
      })
      insertFts(db.raw, {
        title: 'Old History',
        slug: 'old-history',
        body: 'stale history quokka',
        document_id: 'history-publish',
      })

      await svc(db, false).publish('history-publish')

      expect(search(db, 'quokka')).toEqual([])
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id = ?').get('history-publish').n).toBe(1)
      expect(ftsKey(db, 'history-publish')).toBeTruthy()
      assertFtsKeyInvariant(db)
    })

    it('visibility transition cleans an old-worker row when a hidden doc becomes visible', async () => {
      insertDocumentRow(db.raw, 'hidden-wake', { title: 'Hidden Wake', visible: 0 })
      insertFts(db.raw, {
        title: 'Hidden Old',
        slug: 'hidden-old',
        body: 'stale hidden zebra',
        document_id: 'hidden-wake',
      })

      await svc(db, false).saveDraft('hidden-wake', {
        visible: true,
        data: { body: 'awake okapi' },
      }, 'u1')

      expect(search(db, 'zebra')).toEqual([])
      expect(search(db, 'okapi')).toEqual(['hidden-wake'])
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id = ?').get('hidden-wake').n).toBe(1)
      expect(ftsKey(db, 'hidden-wake')).toBeTruthy()
      assertFtsKeyInvariant(db)
    })

    it('reindexType removes unmapped legacy rows in one set-based pass without reconciliation', async () => {
      insertDocumentRow(db.raw, 'legacy-reindex', {
        title: 'Legacy Reindex',
        published: 1,
      })
      db.raw
        .prepare('UPDATE documents SET data = ? WHERE id = ?')
        .run(JSON.stringify({ body: 'reindexed zebra' }), 'legacy-reindex')
      insertFts(db.raw, {
        title: 'Legacy Old',
        slug: 'legacy-old',
        body: 'legacy yak',
        document_id: 'legacy-reindex',
      })
      const control = await svc(db, false).create(
        { typeId: 'article', tenantId: 'default', title: 'Control', data: { body: 'mapped walrus' } },
        'u1',
      )
      const sqls: string[] = []
      const recorder = {
        prepare(sql: string) {
          sqls.push(sql)
          return db.prepare(sql)
        },
        batch(statements: unknown[]) {
          return db.batch(statements as never[])
        },
      }

      await new DocumentProjection(recorder).reindexType('article', 'default', FTS_FIELDS)

      expect(sqls.some((sql) => sql.includes('documents_fts_cleanup_queue'))).toBe(false)
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id = ?').get('legacy-reindex').n).toBe(1)
      expect(search(db, 'yak')).toEqual([])
      expect(search(db, 'zebra')).toEqual(['legacy-reindex'])
      expect(search(db, 'walrus')).toEqual([control.id])
      expect(ftsKey(db, 'legacy-reindex')).toBeTruthy()
      assertFtsKeyInvariant(db)

      // Soft delete removes the mapped row; no legacy duplicate survives to stay publicly searchable.
      await svc(db, false).softDelete('legacy-reindex')
      expect(search(db, 'zebra')).toEqual([])
      assertFtsKeyInvariant(db)
    })

    it('reindexType preserves a live row rewritten by an old worker before cleanup', async () => {
      const control = await svc(db, false).create(
        { typeId: 'article', tenantId: 'default', title: 'Control', data: { body: 'control okapi' } },
        'u1',
      )
      const doc = await svc(db, false).create(
        { typeId: 'article', tenantId: 'default', title: 'Race Live', data: { body: 'before rewrite badger' } },
        'u1',
      )
      let rewritten = false
      const recorder = {
        prepare(sql: string) {
          if (sql === FTS_REINDEX_CLEANUP_SQL && !rewritten) {
            rewritten = true
            simulateOldWorkerRewrite(db, doc.id, {
              title: 'Replacement',
              slug: 'replacement',
              body: 'after rewrite pangolin',
            })
          }
          return db.prepare(sql)
        },
        batch(statements: unknown[]) {
          return db.batch(statements as never[])
        },
      }

      await new DocumentProjection(recorder).reindexType('article', 'default', FTS_FIELDS)

      expect(rewritten).toBe(true)
      expect(search(db, 'pangolin')).toEqual([doc.id])
      expect(search(db, 'badger')).toEqual([])
      expect(search(db, 'okapi')).toEqual([control.id])
      expect(
        db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id = ?').get(doc.id).n,
      ).toBe(1)
      expect(ftsKey(db, doc.id)).toBeUndefined()

      await new MigrationService(db).reconcileFtsKeys()
      expect(ftsKey(db, doc.id)).toBeTruthy()
      assertFtsKeyInvariant(db)
    })

    it('reindexType preserves a live document created by an old worker after its snapshot', async () => {
      await svc(db, false).create(
        { typeId: 'article', tenantId: 'default', title: 'Existing', data: { body: 'existing walrus' } },
        'u1',
      )
      let inserted = false
      const recorder = {
        prepare(sql: string) {
          if (sql === FTS_REINDEX_CLEANUP_SQL && !inserted) {
            inserted = true
            insertDocumentRow(db.raw, 'late-live', { title: 'Late Live', published: 1 })
            insertFts(db.raw, {
              title: 'Late Live',
              slug: 'late-live',
              body: 'late oldworker ocelot',
              document_id: 'late-live',
            })
          }
          return db.prepare(sql)
        },
        batch(statements: unknown[]) {
          return db.batch(statements as never[])
        },
      }

      await new DocumentProjection(recorder).reindexType('article', 'default', FTS_FIELDS)

      expect(inserted).toBe(true)
      expect(search(db, 'ocelot')).toEqual(['late-live'])
      expect(
        db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id = ?').get('late-live').n,
      ).toBe(1)
      expect(
        db.raw
          .prepare('SELECT COUNT(*) n FROM documents_fts_keys WHERE document_id = ?')
          .get('late-live').n,
      ).toBe(0)

      await new MigrationService(db).reconcileFtsKeys()
      expect(ftsKey(db, 'late-live')).toBeTruthy()
      assertFtsKeyInvariant(db)
    })

    it('eraseRoots cleans every version across roots in one set-based FTS scan', async () => {
      insertDocumentRow(db.raw, 'erase-v1', { rootId: 'erase-root-a', title: 'A1', versionNumber: 1 })
      insertDocumentRow(db.raw, 'erase-v2', { rootId: 'erase-root-a', title: 'A2', versionNumber: 2, currentDraft: 0, published: 0, visible: 0 })
      insertDocumentRow(db.raw, 'erase-v3', { rootId: 'erase-root-b', title: 'B1', versionNumber: 1 })
      insertDocumentRow(db.raw, 'erase-v4', { rootId: 'erase-root-b', title: 'B2', versionNumber: 2, currentDraft: 0, published: 0, visible: 0 })
      for (const [id, body] of [
        ['erase-v1', 'erase batch alpha'],
        ['erase-v2', 'erase batch bravo'],
        ['erase-v3', 'erase batch charlie'],
        ['erase-v4', 'erase batch delta'],
      ]) {
        insertFts(db.raw, { title: id, slug: id, body, document_id: id })
      }
      const sqls: string[] = []
      const recorder = {
        prepare(sql: string) {
          sqls.push(sql)
          return db.prepare(sql)
        },
        batch(statements: unknown[]) {
          return db.batch(statements as never[])
        },
      }
      const s = new DocumentsService(recorder, {
        queryableFields: FTS_FIELDS,
        tenantId: 'default',
        typeSchemaVersion: 1,
      })

      await s.eraseRoots(['erase-root-a', 'erase-root-b'], 'default')

      expect(sqls.some((sql) => sql.includes('documents_fts_cleanup_queue'))).toBe(false)
      expect(sqls.filter((sql) => sql.includes('DELETE FROM documents_fts WHERE document_id IN'))).toHaveLength(1)
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents WHERE id IN (?,?,?,?)').get('erase-v1', 'erase-v2', 'erase-v3', 'erase-v4').n).toBe(0)
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts').get().n).toBe(0)
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_keys').get().n).toBe(0)
      assertFtsKeyInvariant(db)
    })

    it('eraseRoots deletes a version committed while the erase batch is awaiting execution', async () => {
      db.raw.pragma('foreign_keys = ON')
      insertDocumentRow(db.raw, 'erase-race-v1', {
        rootId: 'erase-race-root',
        title: 'Race V1',
      })
      insertFts(db.raw, {
        title: 'Race V1',
        slug: 'race-v1',
        body: 'race alpha',
        document_id: 'erase-race-v1',
      })

      let injected = false
      const recorder = {
        prepare(sql: string) {
          return db.prepare(sql)
        },
        batch(statements: unknown[]) {
          if (!injected) {
            injected = true
            insertDocumentRow(db.raw, 'erase-race-v2', {
              rootId: 'erase-race-root',
              title: 'Race V2',
              versionOfId: 'erase-race-v1',
              versionNumber: 2,
              currentDraft: 0,
              published: 0,
              visible: 0,
            })
            insertFts(db.raw, {
              title: 'Race V2',
              slug: 'race-v2',
              body: 'race bravo',
              document_id: 'erase-race-v2',
            })
          }
          return db.batch(statements as never[])
        },
      }
      const s = new DocumentsService(recorder, {
        queryableFields: FTS_FIELDS,
        tenantId: 'default',
        typeSchemaVersion: 1,
      })

      await s.erase('erase-race-root', 'default')

      expect(injected).toBe(true)
      expect(
        db.raw.prepare("SELECT COUNT(*) n FROM documents WHERE root_id = ?").get('erase-race-root').n,
      ).toBe(0)
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts').get().n).toBe(0)
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_keys').get().n).toBe(0)
      assertFtsKeyInvariant(db)
    })

    it('eraseRoots keeps 50 versioned roots under the D1 batch statement limit', async () => {
      const roots = Array.from({ length: 50 }, (_, i) => `cap-root-${i}`)
      db.raw.transaction(() => {
        for (const rootId of roots) {
          for (let version = 1; version <= 10; version++) {
            insertDocumentRow(db.raw, `${rootId}-v${version}`, {
              rootId,
              title: `${rootId} v${version}`,
              versionNumber: version,
              currentDraft: version === 10 ? 1 : 0,
              published: 0,
              visible: version === 10 ? 1 : 0,
            })
          }
        }
      })()

      const batchSizes: number[] = []
      const recorder = {
        prepare(sql: string) {
          return db.prepare(sql)
        },
        batch(statements: unknown[]) {
          batchSizes.push(statements.length)
          return db.batch(statements as never[])
        },
      }
      const s = new DocumentsService(recorder, {
        queryableFields: FTS_FIELDS,
        tenantId: 'default',
        typeSchemaVersion: 1,
      })

      await s.eraseRoots(roots, 'default')

      expect(batchSizes).toHaveLength(1)
      expect(batchSizes[0]).toBeLessThanOrEqual(500)
      expect(
        db.raw
          .prepare("SELECT COUNT(*) n FROM documents WHERE root_id LIKE 'cap-root-%'")
          .get().n,
      ).toBe(0)
    })

    it('bulk delete cleans many unmapped rows with one queued batch marker', async () => {
      const rootIds = Array.from({ length: 8 }, (_, i) => `bulk-unmapped-${i}`)
      for (const [i, rootId] of rootIds.entries()) {
        insertDocumentRow(db.raw, rootId, { rootId, title: `Unmapped ${i}`, published: 1 })
        insertFts(db.raw, {
          title: `Unmapped ${i}`,
          slug: rootId,
          body: `unmapped batch token${i}`,
          document_id: rootId,
        })
      }
      const control = await svc(db, false).create(
        { typeId: 'article', tenantId: 'default', title: 'Control', data: { body: 'control raccoon' } },
        'u1',
      )

      const statements = buildFtsBulkDeleteStatements(
        db,
        `SELECT id FROM documents WHERE tenant_id = ? AND root_id IN (${rootIds.map(() => '?').join(',')})`,
        ['default', ...rootIds],
        { tenantId: 'default' },
      )
      expect(statements).toHaveLength(4)
      await db.batch(statements)

      for (let i = 0; i < rootIds.length; i++) {
        expect(search(db, `token${i}`)).toEqual([])
      }
      expect(search(db, 'raccoon')).toEqual([control.id])
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_cleanup_queue').get().n).toBe(0)
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_cleanup_batches').get().n).toBe(0)
      assertFtsKeyInvariant(db)
    })

    it('erase immediately removes an old-worker-created row that has no key', async () => {
      insertDocumentRow(db.raw, 'old-created-root', { title: 'Old Folder' })
      insertFts(db.raw, {
        title: 'Old Folder',
        slug: 'old-folder',
        body: 'unmapped ocelot',
        document_id: 'old-created-root',
      })

      await svc(db, false).erase('old-created-root', 'default')

      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents WHERE id = ?').get('old-created-root').n).toBe(0)
      expect(search(db, 'ocelot')).toEqual([])
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts WHERE document_id = ?').get('old-created-root').n).toBe(0)
      assertFtsKeyInvariant(db)
    })

    it('bulk delete immediately removes an old-worker-created row that has no key', async () => {
      insertDocumentRow(db.raw, 'old-created-bulk', { rootId: 'old-bulk-root', title: 'Old Bulk' })
      insertFts(db.raw, {
        title: 'Old Bulk',
        slug: 'old-bulk',
        body: 'unmapped pangolin',
        document_id: 'old-created-bulk',
      })
      const control = await svc(db, false).create(
        { typeId: 'article', tenantId: 'default', title: 'Control', data: { body: 'control otter' } },
        'u1',
      )

      const statements = buildFtsBulkDeleteStatements(
        db,
        'SELECT id FROM documents WHERE root_id = ? AND tenant_id = ?',
        ['old-bulk-root', 'default'],
        { tenantId: 'default' },
      )
      expect(statements).toHaveLength(4)
      await db.batch(statements)

      expect(search(db, 'pangolin')).toEqual([])
      expect(search(db, 'otter')).toEqual([control.id])
      assertFtsKeyInvariant(db)
    })

    it('healthy bulk delete with a never-indexed history row does not add fallback cleanup', async () => {
      const s = svc(db, true)
      const doc = await s.create(
        { typeId: 'article', tenantId: 'default', title: 'Live', data: { body: 'live porcupine' } },
        'u1',
      )
      await s.saveDraft(doc.rootId, { data: { body: 'newer porcupine' } }, 'u1')
      const historyIds = db.raw
        .prepare('SELECT id FROM documents WHERE root_id = ? AND is_current_draft = 0')
        .all(doc.rootId)
      expect(historyIds.length).toBe(1)
      expect(
        db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_keys WHERE document_id = ?').get(historyIds[0].id).n,
      ).toBe(0)

      const statements = buildFtsBulkDeleteStatements(
        db,
        'SELECT id FROM documents WHERE root_id = ? AND tenant_id = ?',
        [doc.rootId, 'default'],
        { tenantId: 'default' },
      )
      // The cleanup statements are still present, but the indexed condition queues nothing for the
      // healthy live row and the never-indexed history row, so no marker or unindexed FTS scan runs.
      expect(statements).toHaveLength(4)
      await db.batch(statements)
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_cleanup_queue').get().n).toBe(0)
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_cleanup_batches').get().n).toBe(0)
    })

    it('missing mapping on a never-indexed hidden row does not queue fallback cleanup', async () => {
      insertDocumentRow(db.raw, 'never-indexed', {
        title: 'Hidden',
        visible: 0,
        currentDraft: 1,
        published: 0,
      })
      await db.batch(
        buildFtsBulkDeleteStatements(
          db,
          'SELECT id FROM documents WHERE root_id = ? AND tenant_id = ?',
          ['never-indexed', 'default'],
          { tenantId: 'default' },
        ),
      )
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_cleanup_queue').get().n).toBe(0)
    })

    it('cleanup condition is evaluated atomically inside the batch, not at statement-build time', async () => {
      const s = svc(db, false)
      const doc = await s.create(
        { typeId: 'article', tenantId: 'default', title: 'Race', data: { body: 'original walrus' } },
        'u1',
      )

      // Build (but do not execute) the statements before an old worker rewrites the mapping.
      const statements = buildFtsUpsertStatements(db, {
        documentId: doc.id,
        title: 'Race',
        slug: doc.id,
        body: 'fresh penguin',
        typeId: 'article',
        status: 'draft',
        createdAt: 10,
        updatedAt: 20,
        tenantId: 'default',
        isPublished: false,
      })
      simulateOldWorkerRewrite(db, doc.id, { title: 'Old', slug: doc.id, body: 'stale walrus' })
      await db.batch(statements)

      expect(search(db, 'walrus')).toEqual([])
      expect(search(db, 'penguin')).toEqual([doc.id])
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_cleanup_queue').get().n).toBe(0)
      assertFtsKeyInvariant(db)
    })

    it('delete cleanup condition is evaluated atomically inside the batch', async () => {
      const s = svc(db, false)
      const doc = await s.create(
        { typeId: 'article', tenantId: 'default', title: 'Delete Race', data: { body: 'original walrus' } },
        'u1',
      )

      const statements = new DocumentProjection(db).buildFtsDeleteStatements(doc.id, { tenantId: 'default' })
      simulateOldWorkerRewrite(db, doc.id, { title: 'Old', slug: doc.id, body: 'stale walrus' })
      await db.batch(statements)

      expect(search(db, 'walrus')).toEqual([])
      expect(ftsKey(db, doc.id)).toBeUndefined()
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_cleanup_queue').get().n).toBe(0)
      assertFtsKeyInvariant(db)
    })

    it('cleanup checks are tenant-scoped for single and bulk deletes', async () => {
      insertDocumentRow(db.raw, 'tenant-doc', { title: 'Tenant Doc' })
      insertFts(db.raw, {
        title: 'Tenant Doc',
        slug: 'tenant-doc',
        body: 'tenant secret',
        document_id: 'tenant-doc',
      })

      // A caller scoped to another tenant must not run the unindexed cleanup fallback.
      await db.batch(
        new DocumentProjection(db).buildFtsDeleteStatements('tenant-doc', { tenantId: 'other-tenant' }),
      )
      expect(search(db, 'secret')).toEqual(['tenant-doc'])

      await db.batch(
        buildFtsBulkDeleteStatements(
          db,
          'SELECT id FROM documents WHERE root_id = ? AND tenant_id = ?',
          ['tenant-doc', 'default'],
          { tenantId: 'other-tenant' },
        ),
      )
      expect(search(db, 'secret')).toEqual(['tenant-doc'])

      // The owning tenant cleans the old-worker row up immediately.
      await db.batch(
        new DocumentProjection(db).buildFtsDeleteStatements('tenant-doc', { tenantId: 'default' }),
      )
      expect(search(db, 'secret')).toEqual([])
      assertFtsKeyInvariant(db)
    })

    it('erase unconditionally removes old-worker rows for hidden historical versions', async () => {
      insertDocumentRow(db.raw, 'hidden-version', {
        rootId: 'erase-hidden-root',
        title: 'Hidden Version',
        visible: 0,
        currentDraft: 0,
        published: 0,
      })
      insertFts(db.raw, {
        title: 'Hidden Version',
        slug: 'hidden-version',
        body: 'hidden erasable lynx',
        document_id: 'hidden-version',
      })

      await svc(db, false).erase('erase-hidden-root', 'default')

      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents WHERE id = ?').get('hidden-version').n).toBe(0)
      expect(search(db, 'lynx')).toEqual([])
      assertFtsKeyInvariant(db)
    })

    it('ensureSchemaCompatibility recreates the batch cleanup tables and trigger', async () => {
      db.raw.prepare('DROP TRIGGER documents_fts_cleanup_batches_delete_fts').run()
      db.raw.exec(`CREATE TRIGGER documents_fts_cleanup_queue_delete_fts
        AFTER INSERT ON documents_fts_cleanup_queue
        BEGIN
          DELETE FROM documents_fts WHERE document_id = NEW.document_id;
          DELETE FROM documents_fts_cleanup_queue WHERE document_id = NEW.document_id;
        END`)
      const triggerSql: string[] = []
      const recorder = {
        prepare(sql: string) {
          if (sql.includes('documents_fts_cleanup_batches_delete_fts') || sql.includes('documents_fts_cleanup_queue_delete_fts')) {
            triggerSql.push(sql)
          }
          return db.prepare(sql)
        },
        batch(statements: unknown[]) {
          return db.batch(statements as never[])
        },
      }
      await new MigrationService(recorder).ensureSchemaCompatibility()
      const createBatchTrigger = triggerSql.findIndex((sql) =>
        sql.includes('CREATE TRIGGER IF NOT EXISTS documents_fts_cleanup_batches_delete_fts'),
      )
      const dropLegacyTrigger = triggerSql.findIndex((sql) =>
        sql.includes('DROP TRIGGER IF EXISTS documents_fts_cleanup_queue_delete_fts'),
      )
      expect(createBatchTrigger).toBeGreaterThanOrEqual(0)
      expect(dropLegacyTrigger).toBeGreaterThan(createBatchTrigger)
      expect(
        db.raw
          .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND name = 'documents_fts_cleanup_batches_delete_fts'")
          .get(),
      ).toEqual({ name: 'documents_fts_cleanup_batches_delete_fts' })
      expect(
        db.raw
          .prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'trigger' AND name = 'documents_fts_cleanup_queue_delete_fts'")
          .get().n,
      ).toBe(0)

      db.raw.prepare('DROP TRIGGER documents_fts_cleanup_batches_delete_fts').run()
      db.raw.prepare('DROP TABLE documents_fts_cleanup_queue').run()
      db.raw.prepare('DROP TABLE documents_fts_cleanup_batches').run()
      await new MigrationService(db).ensureSchemaCompatibility()
      expect(
        db.raw
          .prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table' AND name = 'documents_fts_cleanup_queue'")
          .get().n,
      ).toBe(1)
      expect(
        db.raw
          .prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table' AND name = 'documents_fts_cleanup_batches'")
          .get().n,
      ).toBe(1)
      expect(
        db.raw
          .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND name = 'documents_fts_cleanup_batches_delete_fts'")
          .get(),
      ).toEqual({ name: 'documents_fts_cleanup_batches_delete_fts' })
    })

    it('old-worker delete leaving an orphan key is repaired by reconciliation', async () => {
      const s = svc(db, false)
      const a = await s.create({ typeId: 'article', tenantId: 'default', title: 'A', data: { body: 'orphan key target' } }, 'u1')
      expect(ftsKey(db, a.id)).toBeTruthy()

      db.raw.prepare('DELETE FROM documents_fts WHERE document_id = ?').run(a.id)
      expect(search(db, 'orphan')).toEqual([])
      expect(ftsKey(db, a.id)).toBeUndefined() // joined lookup finds no live FTS row
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_keys WHERE document_id = ?').get(a.id).n).toBe(1)

      await new MigrationService(db).reconcileFtsKeys()
      expect(db.raw.prepare('SELECT COUNT(*) n FROM documents_fts_keys WHERE document_id = ?').get(a.id).n).toBe(0)
      assertFtsKeyInvariant(db)
    })
  })

  describe('query plans (no document_id scan of documents_fts)', () => {
    let db

    beforeEach(() => {
      db = createTestD1()
    })
    afterEach(() => db.close())

    const isFullFtsScan = (detail) => /VIRTUAL TABLE INDEX 0:\s*$/.test(detail)
    const isMappedFtsLookup = (detail) => detail.includes('VIRTUAL TABLE INDEX 0:=')
    const isKeyLookup = (details) =>
      details.some((d) =>
        d.includes('SEARCH ') &&
        (d.includes('documents_fts_keys') || /\bSEARCH k\b/.test(d)) &&
        d.includes('document_id=?'),
      )

    it('single-document delete resolves the key index, then looks up the FTS rowid', () => {
      const details = explain(db, FTS_DELETE_BY_DOCUMENT_SQL, ['doc-a', 'doc-a', 'default'])
      expect(details.some(isFullFtsScan)).toBe(false)
      expect(isKeyLookup(details)).toBe(true)
      expect(details.some(isMappedFtsLookup)).toBe(true)
    })

    it('key allocation and stale-key repair avoid a full FTS scan', () => {
      const ensureDetails = explain(db, FTS_ENSURE_KEY_SQL, ['doc-a'])
      expect(ensureDetails.some(isFullFtsScan)).toBe(false)
      expect(ensureDetails.some((d) => d.includes('VIRTUAL TABLE INDEX 192:'))).toBe(true)

      const repairDetails = explain(db, FTS_REPAIR_KEY_SQL, ['doc-a'])
      expect(repairDetails.some(isFullFtsScan)).toBe(false)
      expect(isKeyLookup(repairDetails)).toBe(true)
      expect(repairDetails.some(isMappedFtsLookup)).toBe(true)
    })

    it('insert selects the rowid through the key index without scanning documents_fts', () => {
      const details = explain(db, FTS_INSERT_BY_DOCUMENT_SQL, [
        'title', 'slug', 'body', 'article', 'draft', 1, 2, 'default', 0, 'doc-a',
      ])
      expect(isKeyLookup(details)).toBe(true)
      expect(details.some((d) => d.includes('documents_fts VIRTUAL TABLE'))).toBe(false)
    })

    it('bulk delete uses key lookups and FTS rowid point lookups with each bind used once', () => {
      const sql = buildFtsBulkDeleteSql('SELECT id FROM documents WHERE root_id = ? AND tenant_id = ?')
      const binds = ['root-a', 'default']
      for (const statement of [sql.fts, sql.keys]) {
        expect((statement.match(/\?/g) ?? []).length).toBe(binds.length)
      }
      const details = explain(db, sql.fts, binds)
      expect(details.some(isFullFtsScan)).toBe(false)
      expect(isKeyLookup(details)).toBe(true)
      expect(details.some(isMappedFtsLookup)).toBe(true)

      const keyDetails = explain(db, sql.keys, binds)
      expect(isKeyLookup(keyDetails)).toBe(true)
      expect(keyDetails.some((d) => d.includes('documents_fts VIRTUAL TABLE'))).toBe(false)
    })

    it('50-root bulk delete binds every statement once, under D1 100-parameter limit', () => {
      const roots = Array.from({ length: 50 }, (_, i) => `root-${i}`)
      const select = `SELECT id FROM documents WHERE tenant_id = ? AND root_id IN (${roots.map(() => '?').join(',')})`
      const binds = ['default', ...roots]
      const bound: unknown[][] = []
      const recordingDb = {
        prepare(sql: string) {
          const statement = db.prepare(sql)
          return {
            bind(...args: unknown[]) {
              bound.push(args)
              return statement.bind(...args)
            },
          }
        },
      }
      const conditional = buildFtsBulkDeleteStatements(recordingDb, select, binds, {
        tenantId: 'default',
      })
      expect(conditional).toHaveLength(4)
      // The flush marker takes no binds; the other three statements each bind once.
      expect(bound).toHaveLength(3)
      expect(bound[0]).toHaveLength(binds.length + 1)
      expect(bound[0].at(-1)).toBe('default')
      for (const args of bound) {
        expect(args.length).toBeLessThanOrEqual(100)
      }

      bound.length = 0
      const erase = buildFtsEraseStatements(recordingDb, select, binds)
      expect(erase).toHaveLength(2)
      expect(bound).toHaveLength(2)
      for (const args of bound) {
        expect(args).toHaveLength(binds.length)
        expect(args.length).toBeLessThanOrEqual(100)
      }
    })

    it('indexed mapping health checks and stale-key lookups avoid a full FTS scan', () => {
      const stateDetails = explain(db, FTS_MAPPING_STATE_SQL, ['doc-a'])
      expect(stateDetails.some(isFullFtsScan)).toBe(false)
      expect(isKeyLookup(stateDetails)).toBe(true)
      expect(stateDetails.some(isMappedFtsLookup)).toBe(true)

      const cleanupCheckDetails = explain(db, FTS_QUEUE_CLEANUP_CHECK_SQL, ['doc-a', 'default'])
      expect(cleanupCheckDetails.some(isFullFtsScan)).toBe(false)
      expect(isKeyLookup(cleanupCheckDetails)).toBe(true)
      expect(cleanupCheckDetails.some(isMappedFtsLookup)).toBe(true)

      const upsertCheckDetails = explain(db, FTS_QUEUE_CLEANUP_UPSERT_CHECK_SQL, ['doc-a', 'default'])
      expect(upsertCheckDetails.some(isFullFtsScan)).toBe(false)
      expect(isKeyLookup(upsertCheckDetails)).toBe(true)
      expect(upsertCheckDetails.some(isMappedFtsLookup)).toBe(true)

      const bulkSql = buildFtsBulkDeleteSql(
        'SELECT id FROM documents WHERE root_id = ? AND tenant_id = ?',
      )
      const selectionDetails = explain(db, bulkSql.cleanup, ['root-a', 'default', 'default'])
      expect(selectionDetails.some(isFullFtsScan)).toBe(false)
      expect(isKeyLookup(selectionDetails)).toBe(true)
      expect(selectionDetails.some(isMappedFtsLookup)).toBe(true)
    })
  })
})

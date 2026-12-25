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
  buildFtsBulkDeleteSql,
} from '../../services/fts-index'

const MIGRATIONS_DIR = join(dirname(fileURLToPath(import.meta.url)), '../../../migrations')
const FTS_FIELDS = [{ name: 'body', kind: 'fulltext' }]

function svc(db, versioning = false) {
  return new DocumentsService(db, {
    queryableFields: FTS_FIELDS,
    tenantId: 'default',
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

function insertFts(raw, row) {
  const info = raw
    .prepare(
      `INSERT INTO documents_fts
       (title, slug, body, document_id, type_id, status, created_at, updated_at, tenant_id, is_published)
       VALUES (?,?,?,?,?,?,?,?,?,?)`,
    )
    .run(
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
    )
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

    it('keeps only the newest FTS row for duplicate document_ids and drops unaddressable rows', () => {
      const raw = legacySchemaRaw()
      try {
        const older = insertFts(raw, { title: 'Old', slug: 'dup', body: 'obsolete walrus', document_id: 'dup-doc' })
        const newest = insertFts(raw, { title: 'New', slug: 'dup', body: 'current penguin', document_id: 'dup-doc' })
        insertFts(raw, { title: 'No id', slug: 'none', body: 'orphan', document_id: null })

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

  describe('query plans (no document_id scan of documents_fts)', () => {
    let db

    beforeEach(() => {
      db = createTestD1()
    })
    afterEach(() => db.close())

    const isFullFtsScan = (detail) => detail === 'SCAN documents_fts VIRTUAL TABLE INDEX 0:'
    const isMappedFtsLookup = (detail) => detail.includes('documents_fts VIRTUAL TABLE INDEX 0:=')
    const isKeyLookup = (details) =>
      details.some((d) => d.includes('SEARCH ') && d.includes('documents_fts_keys') && d.includes('document_id=?'))

    it('single-document delete resolves the key index, then looks up the FTS rowid', () => {
      const details = explain(db, FTS_DELETE_BY_DOCUMENT_SQL, ['doc-a'])
      expect(details.some(isFullFtsScan)).toBe(false)
      expect(isKeyLookup(details)).toBe(true)
      expect(details.some(isMappedFtsLookup)).toBe(true)
    })

    it('insert selects the rowid through the key index without scanning documents_fts', () => {
      const details = explain(db, FTS_INSERT_BY_DOCUMENT_SQL, [
        'title', 'slug', 'body', 'article', 'draft', 1, 2, 'default', 0, 'doc-a',
      ])
      expect(isKeyLookup(details)).toBe(true)
      expect(details.some((d) => d.includes('documents_fts VIRTUAL TABLE'))).toBe(false)
    })

    it('bulk delete uses key lookups and FTS rowid point lookups', () => {
      const sql = buildFtsBulkDeleteSql('SELECT id FROM documents WHERE root_id = ? AND tenant_id = ?')
      const details = explain(db, sql.fts, ['root-a', 'default'])
      expect(details.some(isFullFtsScan)).toBe(false)
      expect(isKeyLookup(details)).toBe(true)
      expect(details.some(isMappedFtsLookup)).toBe(true)

      const keyDetails = explain(db, sql.keys, ['root-a', 'default'])
      expect(isKeyLookup(keyDetails)).toBe(true)
      expect(keyDetails.some((d) => d.includes('documents_fts VIRTUAL TABLE'))).toBe(false)
    })
  })
})

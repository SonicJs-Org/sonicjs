// @ts-nocheck
// Integration test for api-media routes (document-authoritative, slice 3).
// Upload is document-primary; legacy `media` writes are best-effort (table may be absent).
// Real SQLite (document tables only), R2 + auth stubbed.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { Hono } from 'hono'
import { createTestD1 } from '../utils/d1-sqlite'
import { bootstrapDocumentTypes } from '../../services/document-types-seed'
import { MediaDocumentService, mediaDocToFile } from '../../services/media-documents'

vi.mock('../../middleware', () => ({
  requireAuth: () => async (c: any, next: any) => {
    c.set('user', { userId: 'u1', email: 'a@b.c', role: 'admin' })
    await next()
  },
}))

import { apiMediaRoutes } from '../../routes/api-media'

function buildApp(db: any, bucket: any) {
  const app = new Hono()
  app.use('*', async (c, next) => {
    ;(c as any).env = { DB: db, MEDIA_BUCKET: bucket, BUCKET_NAME: 'test-bucket' }
    await next()
  })
  app.route('/api/media', apiMediaRoutes)
  return app
}

describe('api-media — document-authoritative upload + delete (slice 3)', () => {
  let db: any
  let app: any
  let putKeys: string[]
  let store: Map<string, any>

  beforeEach(async () => {
    db = createTestD1()
    await bootstrapDocumentTypes(db)
    putKeys = []
    store = new Map()
    const bucket = {
      put: async (k: string, body: any, opts: any = {}) => {
        putKeys.push(k)
        store.set(k, { body, size: typeof body === 'string' ? body.length : body?.size, httpMetadata: opts.httpMetadata, customMetadata: opts.customMetadata })
        return {}
      },
      get: async (k: string) => store.get(k) ?? null,
      head: async (k: string) => store.get(k) ?? null,
      delete: async (k: string) => { store.delete(k) },
    }
    app = buildApp(db, bucket)
  })
  afterEach(() => db.close())

  it('upload creates a media_asset document with generated columns; id = document rootId', async () => {
    const fd = new FormData()
    fd.append('file', new Blob(['hello world'], { type: 'text/plain' }), 'notes.txt')
    fd.append('folder', 'uploads')

    const res = await app.request('/api/media/upload', { method: 'POST', body: fd })
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body.success).toBe(true)
    expect(body.file.id).toBeTruthy()

    // R2 received the bytes.
    expect(putKeys).toHaveLength(1)

    // Document must exist with correct generated columns.
    const doc = db.raw.prepare("SELECT q_media_mime m, q_media_folder f, data, root_id, is_published FROM documents WHERE type_id='media_asset'").get()
    expect(doc).toBeTruthy()
    expect(doc.m).toBe('text/plain')
    expect(doc.f).toBe('uploads')
    expect(doc.is_published).toBe(1)
    const data = JSON.parse(doc.data)
    expect(data.originalName).toBe('notes.txt')
    expect(data.r2Key).toContain('uploads/')

    // Returned id = document rootId.
    expect(body.file.id).toBe(doc.root_id)
  })

  it('upload-multiple creates one document per file', async () => {
    const fd = new FormData()
    fd.append('files', new Blob(['a'], { type: 'text/plain' }), 'a.txt')
    fd.append('files', new Blob(['b'], { type: 'text/plain' }), 'b.txt')
    fd.append('folder', 'uploads')

    const res = await app.request('/api/media/upload-multiple', { method: 'POST', body: fd })
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body.uploaded).toHaveLength(2)

    const count = db.raw.prepare("SELECT COUNT(*) n FROM documents WHERE type_id='media_asset'").get().n
    expect(count).toBe(2)
  })

  it('delete soft-deletes the document', async () => {
    const fd = new FormData()
    fd.append('file', new Blob(['x'], { type: 'text/plain' }), 'del.txt')
    fd.append('folder', 'uploads')

    const upload = await app.request('/api/media/upload', { method: 'POST', body: fd })
    const { file } = await upload.json()

    const del = await app.request(`/api/media/${file.id}`, { method: 'DELETE' })
    expect(del.status).toBe(200)

    const doc = db.raw.prepare('SELECT deleted_at FROM documents WHERE root_id=?').get(file.id)
    expect(doc.deleted_at).not.toBeNull()
  })

  it('bulk-delete soft-deletes multiple documents', async () => {
    const ids: string[] = []
    for (const name of ['x.txt', 'y.txt']) {
      const fd = new FormData()
      fd.append('files', new Blob([name], { type: 'text/plain' }), name)
      fd.append('folder', 'uploads')
      const res = await app.request('/api/media/upload-multiple', { method: 'POST', body: fd })
      const body = await res.json()
      ids.push(body.uploaded[0].id)
    }

    const del = await app.request('/api/media/bulk-delete', { method: 'POST', body: JSON.stringify({ fileIds: ids }), headers: { 'Content-Type': 'application/json' } })
    expect(del.status).toBe(200)
    const body = await del.json()
    expect(body.deleted).toHaveLength(2)

    for (const id of ids) {
      const doc = db.raw.prepare('SELECT deleted_at FROM documents WHERE root_id=?').get(id)
      expect(doc.deleted_at).not.toBeNull()
    }
  })

  // ── Bulk move: legacy row + canonical document reconciliation ─────────────
  // The legacy `media` table is not in the greenfield migrations; create the
  // columns bulk-move reads/writes.
  function createLegacyMediaTable() {
    db.raw.exec(`CREATE TABLE media (
      id TEXT PRIMARY KEY, filename TEXT, original_name TEXT, mime_type TEXT,
      size INTEGER, width INTEGER, height INTEGER, folder TEXT, r2_key TEXT,
      public_url TEXT, thumbnail_url TEXT, alt TEXT, caption TEXT, tags TEXT,
      uploaded_by TEXT, uploaded_at INTEGER, updated_at INTEGER, deleted_at INTEGER
    )`)
  }

  function insertLegacyRow(over: Record<string, any> = {}) {
    const row = {
      id: 'legacy-row-id', filename: 'hero.jpg', original_name: 'Hero.jpg',
      mime_type: 'image/jpeg', size: 10,
      folder: 'uploads', r2_key: 'uploads/hero.jpg',
      public_url: 'https://pub-test-bucket.r2.dev/uploads/hero.jpg',
      uploaded_by: 'u1', uploaded_at: 1_700_000_000, ...over,
    }
    db.raw.prepare(
      'INSERT INTO media (id, filename, original_name, mime_type, size, folder, r2_key, public_url, uploaded_by, uploaded_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
    ).run(row.id, row.filename, row.original_name, row.mime_type, row.size, row.folder, row.r2_key, row.public_url, row.uploaded_by, row.uploaded_at)
    return row
  }

  async function bulkMove(fileIds: string[], folder: string) {
    const res = await app.request('/api/media/bulk-move', {
      method: 'POST',
      body: JSON.stringify({ fileIds, folder }),
      headers: { 'Content-Type': 'application/json' },
    })
    expect(res.status).toBe(200)
    return res.json()
  }

  function canonicalData(rootId: string) {
    const row = db.raw.prepare(
      "SELECT data FROM documents WHERE root_id=? AND is_current_draft=1 AND deleted_at IS NULL",
    ).get(rootId)
    return row ? JSON.parse(row.data) : null
  }

  it('bulk-move syncs a backfilled canonical document whose rootId differs from the legacy id', async () => {
    createLegacyMediaTable()
    insertLegacyRow()
    // Backfill: canonical document with a generated rootId, original upload time.
    const doc = await new MediaDocumentService(db).createFromUpload(
      { filename: 'hero.jpg', originalName: 'Hero.jpg', mimeType: 'image/jpeg', size: 10, folder: 'uploads', r2Key: 'uploads/hero.jpg', uploadedAt: 1_700_000_000 },
      'u1',
    )
    expect(doc.rootId).not.toBe('legacy-row-id')
    store.set('uploads/hero.jpg', { body: '0123456789', size: 10, httpMetadata: { contentType: 'image/jpeg' }, customMetadata: { originalName: 'Hero.jpg', uploadedBy: 'u1' } })

    const body = await bulkMove(['legacy-row-id'], 'archive')
    expect(body.errors).toEqual([])
    expect(body.moved).toHaveLength(1)
    expect(body.moved[0].skipped).toBe(false)

    // Canonical document, legacy row, and R2 all agree on the new location,
    // and the original upload time survives the move.
    const data = canonicalData(doc.rootId)
    expect(data.folder).toBe('archive')
    expect(data.r2Key).toBe('archive/hero.jpg')
    expect(data.uploadedAt).toBe(1_700_000_000)
    const legacy = db.raw.prepare('SELECT folder, r2_key FROM media WHERE id=?').get('legacy-row-id')
    expect(legacy).toMatchObject({ folder: 'archive', r2_key: 'archive/hero.jpg' })
    expect(store.has('archive/hero.jpg')).toBe(true)
    expect(store.has('uploads/hero.jpg')).toBe(false)
    const moved = await new MediaDocumentService(db).getByRootId(doc.rootId)
    expect(mediaDocToFile(moved).uploadedAt).toBe(new Date(1_700_000_000 * 1000).toISOString())
  })

  it('bulk-move reports a canonical sync failure, leaves state untouched, and a retry repairs it', async () => {
    createLegacyMediaTable()
    insertLegacyRow()
    const doc = await new MediaDocumentService(db).createFromUpload(
      { filename: 'hero.jpg', originalName: 'Hero.jpg', mimeType: 'image/jpeg', size: 10, folder: 'uploads', r2Key: 'uploads/hero.jpg', uploadedAt: 1_700_000_000 },
      'u1',
    )
    store.set('uploads/hero.jpg', { body: '0123456789', size: 10, httpMetadata: { contentType: 'image/jpeg' }, customMetadata: { originalName: 'Hero.jpg', uploadedBy: 'u1' } })

    // Force saveDraft's replacement-row insert to fail.
    db.raw.exec("CREATE TRIGGER fail_doc_insert BEFORE INSERT ON documents BEGIN SELECT RAISE(ABORT, 'sync boom'); END")
    const failed = await bulkMove(['legacy-row-id'], 'archive')
    expect(failed.moved).toEqual([])
    expect(failed.errors).toHaveLength(1)
    expect(failed.errors[0].error).toBe('Failed to sync media document')
    // Nothing destructive happened: legacy row, canonical doc, and old
    // object all still point at the old location.
    expect(db.raw.prepare('SELECT folder, r2_key FROM media WHERE id=?').get('legacy-row-id'))
      .toMatchObject({ folder: 'uploads', r2_key: 'uploads/hero.jpg' })
    expect(canonicalData(doc.rootId).r2Key).toBe('uploads/hero.jpg')
    expect(store.has('uploads/hero.jpg')).toBe(true)
    db.raw.exec('DROP TRIGGER fail_doc_insert')

    // Retrying the same move now completes every step.
    const retried = await bulkMove(['legacy-row-id'], 'archive')
    expect(retried.errors).toEqual([])
    expect(retried.moved).toHaveLength(1)
    expect(canonicalData(doc.rootId).r2Key).toBe('archive/hero.jpg')
    expect(db.raw.prepare('SELECT folder, r2_key FROM media WHERE id=?').get('legacy-row-id'))
      .toMatchObject({ folder: 'archive', r2_key: 'archive/hero.jpg' })
    expect(store.has('archive/hero.jpg')).toBe(true)
    expect(store.has('uploads/hero.jpg')).toBe(false)
  })

  it('bulk-move to the current folder reconciles a stale canonical document instead of skipping it', async () => {
    createLegacyMediaTable()
    // Legacy row already moved by an earlier partial attempt; canonical stale.
    insertLegacyRow({ folder: 'archive', r2_key: 'archive/hero.jpg' })
    const doc = await new MediaDocumentService(db).createFromUpload(
      { filename: 'hero.jpg', originalName: 'Hero.jpg', mimeType: 'image/jpeg', size: 10, folder: 'uploads', r2Key: 'uploads/hero.jpg', uploadedAt: 1_700_000_000 },
      'u1',
    )
    store.set('archive/hero.jpg', { body: '0123456789', size: 10, httpMetadata: { contentType: 'image/jpeg' }, customMetadata: { originalName: 'Hero.jpg', uploadedBy: 'u1' } })

    const body = await bulkMove(['legacy-row-id'], 'archive')
    expect(body.errors).toEqual([])
    expect(body.moved[0].skipped).toBe(true)
    expect(canonicalData(doc.rootId)).toMatchObject({ folder: 'archive', r2Key: 'archive/hero.jpg' })
  })

  it('bulk-move still moves a genuine legacy-only row with no canonical document', async () => {
    createLegacyMediaTable()
    insertLegacyRow()
    store.set('uploads/hero.jpg', { body: '0123456789', size: 10, httpMetadata: { contentType: 'image/jpeg' }, customMetadata: { originalName: 'Hero.jpg', uploadedBy: 'u1' } })

    const body = await bulkMove(['legacy-row-id'], 'archive')
    expect(body.errors).toEqual([])
    expect(body.moved).toHaveLength(1)
    expect(db.raw.prepare('SELECT folder, r2_key FROM media WHERE id=?').get('legacy-row-id'))
      .toMatchObject({ folder: 'archive', r2_key: 'archive/hero.jpg' })
    expect(store.has('archive/hero.jpg')).toBe(true)
    expect(store.has('uploads/hero.jpg')).toBe(false)
  })
  // ── Bulk move: target-key claim / retry proof ────────────────────────────
  // A document or object at the target key must not be claimed on filename
  // or presence alone; association or corroborating metadata is required,
  // and anything unproven fails closed with the target left untouched.
  const heroObject = (over: Record<string, any> = {}) => ({
    body: '0123456789', size: 10,
    httpMetadata: { contentType: 'image/jpeg' },
    customMetadata: { originalName: 'Hero.jpg', uploadedBy: 'u1' },
    ...over,
  })

  it('bulk-move refuses to claim an unassociated target-key document sharing only the filename', async () => {
    createLegacyMediaTable()
    insertLegacyRow()
    // Canonical-only document already at the target key, same filename but a
    // different asset (size/original name differ, no legacy association).
    const foreign = await new MediaDocumentService(db).createFromUpload(
      { filename: 'hero.jpg', originalName: 'Other.jpg', mimeType: 'image/jpeg', size: 99, folder: 'archive', r2Key: 'archive/hero.jpg', uploadedAt: 1_600_000_000 },
      'u1',
    )
    store.set('uploads/hero.jpg', heroObject())
    store.set('archive/hero.jpg', heroObject({ body: 'foreign-bytes!', size: 99 }))

    const body = await bulkMove(['legacy-row-id'], 'archive')
    expect(body.moved).toEqual([])
    expect(body.errors).toEqual([{ fileId: 'legacy-row-id', error: 'A file already exists at the target location' }])
    // Nothing overwritten or rebound: target object, foreign document, and
    // legacy row are all exactly as they were.
    expect(store.get('archive/hero.jpg').body).toBe('foreign-bytes!')
    expect(store.has('uploads/hero.jpg')).toBe(true)
    expect(canonicalData(foreign.rootId)).toMatchObject({ r2Key: 'archive/hero.jpg', size: 99 })
    expect(canonicalData(foreign.rootId).legacyMediaId).toBeUndefined()
    expect(db.raw.prepare('SELECT folder, r2_key FROM media WHERE id=?').get('legacy-row-id'))
      .toMatchObject({ folder: 'uploads', r2_key: 'uploads/hero.jpg' })
  })

  it('bulk-move reconciles a corroborated unassociated target-key document on retry (old object gone)', async () => {
    createLegacyMediaTable()
    insertLegacyRow()
    // Partial move predating association recording: document synced to the
    // target key, old object deleted, legacy row never updated. Intrinsic
    // metadata matches the legacy row exactly, so the retry may claim it.
    const doc = await new MediaDocumentService(db).createFromUpload(
      { filename: 'hero.jpg', originalName: 'Hero.jpg', mimeType: 'image/jpeg', size: 10, folder: 'archive', r2Key: 'archive/hero.jpg', uploadedAt: 1_700_000_000 },
      'u1',
    )
    store.set('archive/hero.jpg', heroObject())

    const body = await bulkMove(['legacy-row-id'], 'archive')
    expect(body.errors).toEqual([])
    expect(body.moved).toHaveLength(1)
    expect(canonicalData(doc.rootId)).toMatchObject({ r2Key: 'archive/hero.jpg', legacyMediaId: 'legacy-row-id' })
    expect(db.raw.prepare('SELECT folder, r2_key FROM media WHERE id=?').get('legacy-row-id'))
      .toMatchObject({ folder: 'archive', r2_key: 'archive/hero.jpg' })
  })

  it('bulk-move retry accepts the target object when the associated document already points there', async () => {
    createLegacyMediaTable()
    insertLegacyRow()
    const doc = await new MediaDocumentService(db).createFromUpload(
      { filename: 'hero.jpg', originalName: 'Hero.jpg', mimeType: 'image/jpeg', size: 10, folder: 'uploads', r2Key: 'uploads/hero.jpg', uploadedAt: 1_700_000_000, legacyMediaId: 'legacy-row-id' },
      'u1',
    )
    await new MediaDocumentService(db).updateLocation(
      doc.rootId, { folder: 'archive', r2Key: 'archive/hero.jpg', legacyId: 'legacy-row-id' }, 'u1',
    )
    // Old object deleted, target object carries no move metadata at all;
    // the association is the proof.
    store.set('archive/hero.jpg', { body: '0123456789', size: 10, httpMetadata: {}, customMetadata: {} })

    const body = await bulkMove(['legacy-row-id'], 'archive')
    expect(body.errors).toEqual([])
    expect(body.moved).toHaveLength(1)
    expect(db.raw.prepare('SELECT folder, r2_key FROM media WHERE id=?').get('legacy-row-id'))
      .toMatchObject({ folder: 'archive', r2_key: 'archive/hero.jpg' })
  })

  it('bulk-move does not attach an orphan target object when the old object is missing', async () => {
    createLegacyMediaTable()
    insertLegacyRow()
    // Canonical document still at the old key; old object gone; an unrelated
    // object sits at the target. Presence there is not proof of ownership.
    const doc = await new MediaDocumentService(db).createFromUpload(
      { filename: 'hero.jpg', originalName: 'Hero.jpg', mimeType: 'image/jpeg', size: 10, folder: 'uploads', r2Key: 'uploads/hero.jpg', uploadedAt: 1_700_000_000, legacyMediaId: 'legacy-row-id' },
      'u1',
    )
    store.set('archive/hero.jpg', heroObject({ body: 'orphan-orphan!', size: 14, customMetadata: { originalName: 'Orphan.jpg', uploadedBy: 'someone-else' } }))

    const body = await bulkMove(['legacy-row-id'], 'archive')
    expect(body.moved).toEqual([])
    expect(body.errors).toEqual([{ fileId: 'legacy-row-id', error: 'A file already exists at the target location' }])
    expect(store.get('archive/hero.jpg').body).toBe('orphan-orphan!')
    expect(canonicalData(doc.rootId).r2Key).toBe('uploads/hero.jpg')
    expect(db.raw.prepare('SELECT folder, r2_key FROM media WHERE id=?').get('legacy-row-id'))
      .toMatchObject({ folder: 'uploads', r2_key: 'uploads/hero.jpg' })
  })

  it('bulk-move legacy-only retry accepts a target copy proven by its move metadata', async () => {
    createLegacyMediaTable()
    insertLegacyRow()
    // No canonical document; an earlier attempt copied to the target and
    // deleted the old object before the legacy update failed.
    store.set('archive/hero.jpg', heroObject({
      customMetadata: { originalName: 'Hero.jpg', uploadedBy: 'u1', movedBy: 'u1', movedAt: '2026-01-01T00:00:00.000Z' },
    }))

    const body = await bulkMove(['legacy-row-id'], 'archive')
    expect(body.errors).toEqual([])
    expect(body.moved).toHaveLength(1)
    expect(db.raw.prepare('SELECT folder, r2_key FROM media WHERE id=?').get('legacy-row-id'))
      .toMatchObject({ folder: 'archive', r2_key: 'archive/hero.jpg' })
  })

  it('bulk-move legacy-only retry refuses an unproven target object when the old object is missing', async () => {
    createLegacyMediaTable()
    insertLegacyRow()
    store.set('archive/hero.jpg', heroObject()) // no movedBy stamp: not this move's copy

    const body = await bulkMove(['legacy-row-id'], 'archive')
    expect(body.moved).toEqual([])
    expect(body.errors).toEqual([{ fileId: 'legacy-row-id', error: 'A file already exists at the target location' }])
    expect(db.raw.prepare('SELECT folder, r2_key FROM media WHERE id=?').get('legacy-row-id'))
      .toMatchObject({ folder: 'uploads', r2_key: 'uploads/hero.jpg' })
  })

  it('bulk-move does not overwrite a target object occupied by another document', async () => {
    createLegacyMediaTable()
    insertLegacyRow()
    // This file's document is at the old key; a different document (no
    // legacy row) occupies the target key.
    await new MediaDocumentService(db).createFromUpload(
      { filename: 'hero.jpg', originalName: 'Hero.jpg', mimeType: 'image/jpeg', size: 10, folder: 'uploads', r2Key: 'uploads/hero.jpg', uploadedAt: 1_700_000_000, legacyMediaId: 'legacy-row-id' },
      'u1',
    )
    const occupant = await new MediaDocumentService(db).createFromUpload(
      { filename: 'other.jpg', originalName: 'Other.jpg', mimeType: 'image/jpeg', size: 99, folder: 'archive', r2Key: 'archive/hero.jpg' },
      'u1',
    )
    store.set('uploads/hero.jpg', heroObject())
    store.set('archive/hero.jpg', heroObject({ body: 'occupant-bytes', size: 99 }))

    const body = await bulkMove(['legacy-row-id'], 'archive')
    expect(body.moved).toEqual([])
    expect(body.errors).toEqual([{ fileId: 'legacy-row-id', error: 'A file already exists at the target location' }])
    expect(store.get('archive/hero.jpg').body).toBe('occupant-bytes')
    expect(canonicalData(occupant.rootId).r2Key).toBe('archive/hero.jpg')
    expect(store.has('uploads/hero.jpg')).toBe(true)
  })

  it('bulk-move does not overwrite an orphan target object while the old object exists', async () => {
    createLegacyMediaTable()
    insertLegacyRow()
    store.set('uploads/hero.jpg', heroObject())
    store.set('archive/hero.jpg', heroObject({ body: 'orphan-orphan!', size: 14, customMetadata: {} }))

    const body = await bulkMove(['legacy-row-id'], 'archive')
    expect(body.moved).toEqual([])
    expect(body.errors).toEqual([{ fileId: 'legacy-row-id', error: 'A file already exists at the target location' }])
    expect(store.get('archive/hero.jpg').body).toBe('orphan-orphan!')
    expect(store.has('uploads/hero.jpg')).toBe(true)
  })

})

// @ts-nocheck
// Integration tests for admin-media routes (document-authoritative, slice 3).
// Upload is document-primary; legacy `media` writes are best-effort (table may be absent in harness).
// Real SQLite (document tables only), R2 + auth stubbed.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { Hono } from 'hono'
import { createTestD1 } from '../utils/d1-sqlite'
import { bootstrapDocumentTypes } from '../../services/document-types-seed'

vi.mock('../../middleware', () => ({
  requireAuth: () => async (c: any, next: any) => {
    c.set('user', { userId: 'u1', email: 'a@b.c', role: 'admin' })
    await next()
  },
  requireRole: () => async (_c: any, next: any) => next(),
}))

import { adminMediaRoutes } from '../../routes/admin-media'
import { MediaDocumentService, MEDIA_QUERYABLE } from '../../services/media-documents'

function buildApp(db: any, bucket: any) {
  const app = new Hono()
  app.use('*', async (c, next) => {
    ;(c as any).env = { DB: db, MEDIA_BUCKET: bucket }
    await next()
  })
  app.route('/admin/media', adminMediaRoutes)
  return app
}

describe('admin-media — document-authoritative upload + reference-aware delete (slice 3)', () => {
  let db: any
  let app: any
  let bucket: any

  beforeEach(async () => {
    db = createTestD1()
    await bootstrapDocumentTypes(db)
    await db.applyScalarSchema('media_asset', MEDIA_QUERYABLE)
    bucket = { put: async () => ({}), get: async () => null, delete: vi.fn(async () => {}) }
    app = buildApp(db, bucket)
  })
  afterEach(() => db.close())

  async function upload(name = 'doc.txt') {
    const fd = new FormData()
    fd.append('files', new Blob(['data'], { type: 'text/plain' }), name)
    fd.append('folder', 'uploads')
    return app.request('/admin/media/upload', { method: 'POST', body: fd })
  }

  it('upload creates a media_asset document (document-primary)', async () => {
    const res = await upload()
    expect(res.status).toBe(200)
    // Document is primary — must exist with correct fields.
    const doc = db.raw.prepare("SELECT q_media_mime m, data, root_id FROM documents WHERE type_id='media_asset'").get()
    expect(doc).toBeTruthy()
    expect(doc.m).toBe('text/plain')
    expect(JSON.parse(doc.data).originalName).toBe('doc.txt')
  })

  it('delete succeeds when there are no strong references', async () => {
    await upload('free.txt')
    const docRoot = db.raw.prepare("SELECT root_id FROM documents WHERE type_id='media_asset'").get()
    const rootId = docRoot.root_id

    const res = await app.request(`/admin/media/${rootId}`, { method: 'DELETE' })
    expect(res.status).toBe(200)
    // Document must be soft-deleted.
    const doc = db.raw.prepare('SELECT deleted_at FROM documents WHERE root_id=?').get(rootId)
    expect(doc.deleted_at).not.toBeNull()
  })

  it('delete is BLOCKED when the backing document has a strong inbound reference', async () => {
    await upload('used.txt')
    const docRoot = db.raw.prepare("SELECT root_id FROM documents WHERE type_id='media_asset'").get()
    const rootId = docRoot.root_id

    // A live consumer doc + a STRONG reference to the media root.
    db.raw.prepare("INSERT INTO document_types (id,name,display_name,schema,queryable_fields,settings,source,schema_version,is_system,is_active,created_at,updated_at) VALUES ('faq2','faq2','FAQ2','{}','[]','{}','system',1,1,1,1,1)").run()
    db.raw.prepare("INSERT INTO documents (id,root_id,type_id,is_current_draft,is_published,data,created_at,updated_at) VALUES ('c1','c1','faq2',1,1,'{}',1,1)").run()
    db.raw.prepare("INSERT INTO document_references (id,tenant_id,from_root_id,from_document_id,field_name,ordinal,to_root_id,ref_strength,created_at) VALUES ('r1','default','c1','c1','image',0,?,'strong',1)").run(rootId)

    const res = await app.request(`/admin/media/${rootId}`, { method: 'DELETE' })
    expect(res.status).toBe(200)
    expect(await res.text()).toMatch(/cannot be deleted/i)
    // Document must NOT be soft-deleted.
    const doc = db.raw.prepare('SELECT deleted_at FROM documents WHERE root_id=?').get(rootId)
    expect(doc.deleted_at).toBeNull()
  })

  // A partially completed move can leave the media_asset document and the
  // legacy row pointing at different keys. The selector serves the
  // document's current key, so content may reference that key while the
  // legacy row's key looks unused — cleanup must check both before deleting.
  async function seedDivergedAsset({ docKey, legacyKey, contentUrl }: any) {
    const svc = new MediaDocumentService(db)
    const doc = await svc.createFromUpload(
      {
        filename: 'hero.jpg',
        originalName: 'Hero.jpg',
        mimeType: 'image/jpeg',
        size: 10,
        folder: docKey.split('/')[0],
        r2Key: docKey,
      },
      'u1',
    )
    // Record the legacy association the way a move sync does, without
    // changing the document's key.
    await svc.updateLocation(
      doc.rootId,
      { folder: docKey.split('/')[0], r2Key: docKey, legacyId: 'legacy-1' },
      'u1',
    )
    db.raw.prepare('CREATE TABLE media (id TEXT PRIMARY KEY, r2_key TEXT, filename TEXT, deleted_at INTEGER)').run()
    db.raw.prepare('INSERT INTO media (id, r2_key, filename) VALUES (?, ?, ?)').run('legacy-1', legacyKey, 'hero.jpg')
    if (contentUrl) {
      db.raw.prepare("INSERT INTO document_types (id,name,display_name,schema,queryable_fields,settings,source,schema_version,is_system,is_active,created_at,updated_at) VALUES ('faq2','faq2','FAQ2','{}','[]','{}','system',1,1,1,1,1)").run()
      db.raw
        .prepare("INSERT INTO documents (id,root_id,type_id,tenant_id,is_current_draft,is_published,data,created_at,updated_at) VALUES ('c1','c1','faq2','default',1,1,?,1,1)")
        .run(JSON.stringify({ img: contentUrl }))
    }
    return doc
  }

  function expectAssetKept(rootId: string) {
    const doc = db.raw.prepare('SELECT deleted_at FROM documents WHERE root_id=? AND is_current_draft=1').get(rootId)
    expect(doc.deleted_at).toBeNull()
    const legacy = db.raw.prepare('SELECT deleted_at FROM media WHERE id=?').get('legacy-1')
    expect(legacy.deleted_at).toBeNull()
    expect(bucket.delete).not.toHaveBeenCalled()
  }

  it('cleanup keeps an asset referenced by the document key after a partial move (legacy row still on the old key)', async () => {
    // Move synced the document to archive/ but the legacy-row update failed,
    // so the legacy row still carries uploads/ and only the new URL is used.
    const doc = await seedDivergedAsset({
      docKey: 'archive/hero.jpg',
      legacyKey: 'uploads/hero.jpg',
      contentUrl: 'https://cdn.example.com/media/archive/hero.jpg',
    })

    const res = await app.request('/admin/media/cleanup', { method: 'DELETE' })
    expect(res.status).toBe(200)
    expect(await res.text()).toMatch(/No unused media files/i)
    expectAssetKept(doc.rootId)
  })

  it('cleanup keeps an asset referenced by the document key when the legacy row moved first', async () => {
    // Mirror image: legacy row on the new key, document (and the URL the
    // selector hands out) still on the old key that content references.
    const doc = await seedDivergedAsset({
      docKey: 'uploads/hero.jpg',
      legacyKey: 'archive/hero.jpg',
      contentUrl: '/files/uploads/hero.jpg',
    })

    const res = await app.request('/admin/media/cleanup', { method: 'DELETE' })
    expect(res.status).toBe(200)
    expect(await res.text()).toMatch(/No unused media files/i)
    expectAssetKept(doc.rootId)
  })

  it('cleanup fails closed when the filename matches multiple documents and no exact association exists', async () => {
    // Two live documents carry the filename; the legacy row matches neither
    // by id nor key, so which document (if any) is this asset is a guess.
    // Deleting the legacy object/row around them could strand a used asset.
    const svc = new MediaDocumentService(db)
    const meta = { filename: 'hero.jpg', originalName: 'Hero.jpg', mimeType: 'image/jpeg', size: 10 }
    const a = await svc.createFromUpload({ ...meta, folder: 'archive', r2Key: 'archive/hero.jpg' }, 'u1')
    const b = await svc.createFromUpload({ ...meta, folder: 'photos', r2Key: 'photos/hero.jpg' }, 'u1')
    db.raw.prepare('CREATE TABLE media (id TEXT PRIMARY KEY, r2_key TEXT, filename TEXT, deleted_at INTEGER)').run()
    db.raw.prepare('INSERT INTO media (id, r2_key, filename) VALUES (?, ?, ?)').run('legacy-1', 'uploads/hero.jpg', 'hero.jpg')
    db.raw.prepare("INSERT INTO document_types (id,name,display_name,schema,queryable_fields,settings,source,schema_version,is_system,is_active,created_at,updated_at) VALUES ('faq2','faq2','FAQ2','{}','[]','{}','system',1,1,1,1,1)").run()
    db.raw
      .prepare("INSERT INTO documents (id,root_id,type_id,tenant_id,is_current_draft,is_published,data,created_at,updated_at) VALUES ('c1','c1','faq2','default',1,1,?,1,1)")
      .run(JSON.stringify({ img: '/files/archive/hero.jpg' }))

    const res = await app.request('/admin/media/cleanup', { method: 'DELETE' })
    expect(res.status).toBe(200)
    expect(await res.text()).toMatch(/Failed to delete 1 file/i)
    expect(bucket.delete).not.toHaveBeenCalled()
    expect(db.raw.prepare('SELECT deleted_at FROM media WHERE id=?').get('legacy-1').deleted_at).toBeNull()
    for (const doc of [a, b]) {
      const stored = db.raw.prepare('SELECT deleted_at FROM documents WHERE root_id=? AND is_current_draft=1').get(doc.rootId)
      expect(stored.deleted_at).toBeNull()
    }
  })

  it('cleanup still removes a diverged asset referenced under neither key, deleting both objects', async () => {
    const doc = await seedDivergedAsset({
      docKey: 'archive/hero.jpg',
      legacyKey: 'uploads/hero.jpg',
      contentUrl: 'https://cdn.example.com/media/uploads/other.jpg',
    })

    const res = await app.request('/admin/media/cleanup', { method: 'DELETE' })
    expect(res.status).toBe(200)
    expect(await res.text()).toMatch(/cleaned up 1 unused/i)
    const deletedKeys = bucket.delete.mock.calls.map((call: any[]) => call[0]).sort()
    expect(deletedKeys).toEqual(['archive/hero.jpg', 'uploads/hero.jpg'])
    const stored = db.raw.prepare('SELECT deleted_at FROM documents WHERE root_id=? AND is_current_draft=1').get(doc.rootId)
    expect(stored.deleted_at).not.toBeNull()
    const legacy = db.raw.prepare('SELECT deleted_at FROM media WHERE id=?').get('legacy-1')
    expect(legacy.deleted_at).not.toBeNull()
  })
  it('cleanup fails closed when a filename-only document could belong to either of two legacy rows', async () => {
    // One stale document carries the filename; two legacy rows share it and
    // neither matches the document by id or key. Batch resolution must not
    // claim it for either row (namesake counts come from the loaded rows).
    const svc = new MediaDocumentService(db)
    const doc = await svc.createFromUpload(
      { filename: 'hero.jpg', originalName: 'Hero.jpg', mimeType: 'image/jpeg', size: 10, folder: 'archive', r2Key: 'archive/hero.jpg' },
      'u1',
    )
    db.raw.prepare('CREATE TABLE media (id TEXT PRIMARY KEY, r2_key TEXT, filename TEXT, deleted_at INTEGER)').run()
    db.raw.prepare('INSERT INTO media (id, r2_key, filename) VALUES (?, ?, ?)').run('legacy-1', 'uploads/hero.jpg', 'hero.jpg')
    db.raw.prepare('INSERT INTO media (id, r2_key, filename) VALUES (?, ?, ?)').run('legacy-2', 'photos/hero.jpg', 'hero.jpg')

    const res = await app.request('/admin/media/cleanup', { method: 'DELETE' })
    expect(res.status).toBe(200)
    expect(await res.text()).toMatch(/Failed to delete 2 files/i)
    expect(bucket.delete).not.toHaveBeenCalled()
    expect(db.raw.prepare('SELECT COUNT(*) n FROM media WHERE deleted_at IS NULL').get().n).toBe(2)
    expect(db.raw.prepare('SELECT deleted_at FROM documents WHERE root_id=? AND is_current_draft=1').get(doc.rootId).deleted_at).toBeNull()
  })

})

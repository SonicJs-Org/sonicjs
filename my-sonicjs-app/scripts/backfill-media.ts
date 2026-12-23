/**
 * Backfill: mirror existing `media` rows into media_asset documents (Phase 6).
 * Non-destructive — legacy media rows are left in place. Idempotent: a file whose r2Key already has a
 * media_asset document is not recreated, so re-running is safe (and it complements the upload dual-write,
 * which only mirrors NEW uploads). Re-running also repairs documents an earlier backfill created before
 * the payload carried uploadedAt/legacyMediaId: they are stamped with the legacy row's original upload
 * time and association instead of showing the backfill time.
 *
 * Run from my-sonicjs-app/:
 *   npx tsx scripts/backfill-media.ts
 */
import { getPlatformProxy } from 'wrangler'
import { bootstrapDocumentTypes } from '../../packages/core/src/services/document-types-seed'
import { MediaDocumentService } from '../../packages/core/src/services/media-documents'

async function backfill() {
  const { env, dispose } = await getPlatformProxy()
  const db = (env as any).DB as D1Database
  if (!db) {
    console.error('❌ DB binding not found. Check wrangler.toml.')
    process.exit(1)
  }

  try {
    await bootstrapDocumentTypes(db)
    const svc = new MediaDocumentService(db, 'default')

    const { results: rows } = await db
      .prepare('SELECT * FROM media WHERE deleted_at IS NULL')
      .all<any>()
    console.log(`Found ${rows?.length ?? 0} media rows to consider.`)

    let created = 0
    let repaired = 0
    let skipped = 0
    for (const row of rows ?? []) {
      // Existing mirror at this r2Key: repair its uploadedAt/association
      // from the legacy row (earlier backfills stamped neither), or skip it
      // untouched when it does not corroborate this row.
      const repair = await svc.repairLegacyMirror({
        legacyId: row.id,
        r2Key: row.r2_key,
        filename: row.filename ?? null,
        originalName: row.original_name ?? null,
        mimeType: row.mime_type ?? null,
        size: typeof row.size === 'number' ? row.size : null,
        uploadedBy: row.uploaded_by ?? null,
        uploadedAt: typeof row.uploaded_at === 'number' ? row.uploaded_at : null,
      })
      if (repair === 'repaired') {
        repaired++
        console.log(`  ↻ repaired ${row.filename} (uploadedAt/association from legacy row)`)
        continue
      }
      if (repair !== 'missing') {
        skipped++
        if (repair === 'skipped-ambiguous' || repair === 'skipped-foreign') {
          console.warn(`  ⚠ skipped ${row.filename}: ${repair === 'skipped-ambiguous' ? 'multiple documents share its r2Key' : 'document at its r2Key does not match this legacy row'}`)
        }
        continue
      }

      const doc = await svc.createFromUpload(
        {
          filename: row.filename,
          originalName: row.original_name ?? row.filename,
          mimeType: row.mime_type ?? 'application/octet-stream',
          size: row.size ?? 0,
          width: row.width ?? null,
          height: row.height ?? null,
          folder: row.folder ?? 'uploads',
          r2Key: row.r2_key,
          alt: row.alt ?? '',
          caption: row.caption ?? '',
          tags: row.tags ? (typeof row.tags === 'string' ? JSON.parse(row.tags) : row.tags) : [],
          // Preserve the original upload time (legacy uploaded_at is epoch
          // seconds) instead of stamping the asset with the backfill time,
          // and record the legacy association for exact reconciliation.
          uploadedAt: typeof row.uploaded_at === 'number' ? row.uploaded_at : undefined,
          legacyMediaId: row.id,
        },
        row.uploaded_by ?? undefined,
      )
      created++
      console.log(`  ✓ ${doc.rootId}  ${row.filename}`)
    }

    console.log(`\nDone. Created ${created} media_asset document(s); repaired ${repaired}; skipped ${skipped} already-mirrored.`)
    console.log('Legacy media rows were left in place.')
  } finally {
    await dispose()
  }
}

backfill()

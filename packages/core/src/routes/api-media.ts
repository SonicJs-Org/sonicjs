import { Hono } from 'hono'
import { z } from 'zod'
import { requireAuth } from '../middleware'
import type { Bindings, Variables } from '../app'
import { MediaDocumentService, buildMediaPublicUrl } from '../services/media-documents'
import { getRequestTenant } from '../services/document-request-context'

// Re-exported so callers/tests that know the media routes can build the same
// public URL the upload handlers store (see services/media-documents).
export { buildMediaPublicUrl }

// Helper function to generate short IDs (replacement for nanoid)
function generateId(): string {
  return crypto.randomUUID().replace(/-/g, '').substring(0, 21)
}

// Helper function for emitting events (simplified for core package)
async function emitEvent(eventName: string, data: any) {
  console.log(`[Event] ${eventName}:`, data)
  // TODO: Implement proper event system when plugin architecture is ready
}

// File validation schema
const fileValidationSchema = z.object({
  name: z.string().min(1).max(255),
  type: z.string().refine(
    (type) => {
      const allowedTypes = [
        // Images
        'image/jpeg', 'image/jpg', 'image/png', 'image/gif', 'image/webp', 'image/svg+xml',
        // Documents
        'application/pdf', 'text/plain', 'application/msword', 
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        // Videos
        'video/mp4', 'video/webm', 'video/ogg', 'video/avi', 'video/mov',
        // Audio
        'audio/mp3', 'audio/wav', 'audio/ogg', 'audio/m4a'
      ]
      return allowedTypes.includes(type)
    },
    { message: 'Unsupported file type' }
  ),
  size: z.number().min(1).max(50 * 1024 * 1024) // 50MB max
})

export const apiMediaRoutes = new Hono<{ Bindings: Bindings; Variables: Variables }>()

// Apply auth middleware to all routes
apiMediaRoutes.use('*', requireAuth())

// Upload single file
apiMediaRoutes.post('/upload', async (c) => {
  try {
    const user = c.get('user')!
    const formData = await c.req.formData()
    const fileData = formData.get('file')

    if (!fileData || typeof fileData === 'string') {
      return c.json({ error: 'No file provided' }, 400)
    }

    const file = fileData as File

    // Validate file
    const validation = fileValidationSchema.safeParse({
      name: file.name,
      type: file.type,
      size: file.size
    })

    if (!validation.success) {
      return c.json({ 
        error: 'File validation failed', 
        details: validation.error.issues 
      }, 400)
    }

    // Generate unique filename and R2 key
    const fileId = generateId()
    const fileExtension = file.name.split('.').pop() || ''
    const filename = `${fileId}.${fileExtension}`
    const folder = formData.get('folder') as string || 'uploads'
    const r2Key = `${folder}/${filename}`

    // Upload to R2
    const arrayBuffer = await file.arrayBuffer()
    const uploadResult = await c.env.MEDIA_BUCKET.put(r2Key, arrayBuffer, {
      httpMetadata: {
        contentType: file.type,
        contentDisposition: `inline; filename="${file.name}"`
      },
      customMetadata: {
        originalName: file.name,
        uploadedBy: user.userId,
        uploadedAt: new Date().toISOString()
      }
    })

    if (!uploadResult) {
      return c.json({ error: 'Failed to upload file to storage' }, 500)
    }

    // Generate public URL (r2.dev by default; MEDIA_PUBLIC_BASE override)
    const publicUrl = buildMediaPublicUrl(c.env, r2Key)

    // Extract image dimensions if it's an image
    let width: number | null = null
    let height: number | null = null
    
    if (file.type.startsWith('image/') && !file.type.includes('svg')) {
      try {
        const dimensions = await getImageDimensions(arrayBuffer)
        width = dimensions.width
        height = dimensions.height
      } catch (error) {
        console.warn('Failed to extract image dimensions:', error)
      }
    }

    // Generate thumbnail URL for images
    let thumbnailUrl: string | null = null
    if (file.type.startsWith('image/') && c.env.IMAGES_ACCOUNT_ID) {
      thumbnailUrl = `https://imagedelivery.net/${c.env.IMAGES_ACCOUNT_ID}/${r2Key}/thumbnail`
    }

    // Create media_asset document (primary — rootId is the canonical file ID).
    const doc = await new MediaDocumentService(c.env.DB, getRequestTenant(c)).createFromUpload(
      { filename, originalName: file.name, mimeType: file.type, size: file.size, width, height, folder, r2Key },
      user.userId,
    )
    const canonicalId = doc.rootId

    // R12: also write legacy media row (non-fatal if table absent on fresh installs).
    const mediaRecord = {
      id: canonicalId,
      filename,
      original_name: file.name,
      mime_type: file.type,
      size: file.size,
      width,
      height,
      folder,
      r2_key: r2Key,
      public_url: publicUrl,
      thumbnail_url: thumbnailUrl,
      uploaded_by: user.userId,
      uploaded_at: Math.floor(Date.now() / 1000),
    }
    try {
      await c.env.DB.prepare(`
        INSERT INTO media (
          id, filename, original_name, mime_type, size, width, height,
          folder, r2_key, public_url, thumbnail_url, uploaded_by, uploaded_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        mediaRecord.id, mediaRecord.filename, mediaRecord.original_name,
        mediaRecord.mime_type, mediaRecord.size, mediaRecord.width, mediaRecord.height,
        mediaRecord.folder, mediaRecord.r2_key, mediaRecord.public_url,
        mediaRecord.thumbnail_url, mediaRecord.uploaded_by, mediaRecord.uploaded_at
      ).run()
    } catch { /* legacy table absent — non-fatal */ }

    await emitEvent('media.upload', { id: canonicalId, filename })

    return c.json({
      success: true,
      file: {
        id: canonicalId,
        filename: mediaRecord.filename,
        originalName: mediaRecord.original_name,
        mimeType: mediaRecord.mime_type,
        size: mediaRecord.size,
        width: mediaRecord.width,
        height: mediaRecord.height,
        r2_key: mediaRecord.r2_key,
        publicUrl: mediaRecord.public_url,
        thumbnailUrl: mediaRecord.thumbnail_url,
        uploadedAt: new Date(mediaRecord.uploaded_at * 1000).toISOString()
      }
    })
  } catch (error) {
    console.error('Upload error:', error)
    return c.json({ error: 'Upload failed' }, 500)
  }
})

// Upload multiple files
apiMediaRoutes.post('/upload-multiple', async (c) => {
  try {
    const user = c.get('user')!
    const formData = await c.req.formData()
    const filesData = formData.getAll('files')

    // Filter out strings and ensure we only have File objects
    const files: File[] = []
    for (const f of filesData) {
      if (typeof f !== 'string') {
        files.push(f as File)
      }
    }

    if (!files || files.length === 0) {
      return c.json({ error: 'No files provided' }, 400)
    }

    const uploadResults = []
    const errors = []

    for (const file of files) {
      try {
        // Validate file
        const validation = fileValidationSchema.safeParse({
          name: file.name,
          type: file.type,
          size: file.size
        })

        if (!validation.success) {
          errors.push({
            filename: file.name,
            error: 'Validation failed',
            details: validation.error.issues
          })
          continue
        }

        // Generate unique filename and R2 key
        const fileId = generateId()
        const fileExtension = file.name.split('.').pop() || ''
        const filename = `${fileId}.${fileExtension}`
        const folder = formData.get('folder') as string || 'uploads'
        const r2Key = `${folder}/${filename}`

        // Upload to R2
        const arrayBuffer = await file.arrayBuffer()
        const uploadResult = await c.env.MEDIA_BUCKET.put(r2Key, arrayBuffer, {
          httpMetadata: {
            contentType: file.type,
            contentDisposition: `inline; filename="${file.name}"`
          },
          customMetadata: {
            originalName: file.name,
            uploadedBy: user.userId,
            uploadedAt: new Date().toISOString()
          }
        })

        if (!uploadResult) {
          errors.push({
            filename: file.name,
            error: 'Failed to upload to storage'
          })
          continue
        }

        // Generate public URL (r2.dev by default; MEDIA_PUBLIC_BASE override)
        const publicUrl = buildMediaPublicUrl(c.env, r2Key)

        // Extract image dimensions if it's an image
        let width: number | null = null
        let height: number | null = null
        
        if (file.type.startsWith('image/') && !file.type.includes('svg')) {
          try {
            const dimensions = await getImageDimensions(arrayBuffer)
            width = dimensions.width
            height = dimensions.height
          } catch (error) {
            console.warn('Failed to extract image dimensions:', error)
          }
        }

        // Generate thumbnail URL for images
        let thumbnailUrl: string | null = null
        if (file.type.startsWith('image/') && c.env.IMAGES_ACCOUNT_ID) {
          thumbnailUrl = `https://imagedelivery.net/${c.env.IMAGES_ACCOUNT_ID}/${r2Key}/thumbnail`
        }

        // Create media_asset document (primary).
        const doc = await new MediaDocumentService(c.env.DB, getRequestTenant(c)).createFromUpload(
          { filename, originalName: file.name, mimeType: file.type, size: file.size, width, height, folder, r2Key },
          user.userId,
        )
        const canonicalId = doc.rootId

        // R12: also write legacy media row (non-fatal if table absent).
        const mediaRecord = {
          id: canonicalId,
          filename,
          original_name: file.name,
          mime_type: file.type,
          size: file.size,
          width,
          height,
          folder,
          r2_key: r2Key,
          public_url: publicUrl,
          thumbnail_url: thumbnailUrl,
          uploaded_by: user.userId,
          uploaded_at: Math.floor(Date.now() / 1000),
        }
        try {
          await c.env.DB.prepare(`
            INSERT INTO media (
              id, filename, original_name, mime_type, size, width, height,
              folder, r2_key, public_url, thumbnail_url, uploaded_by, uploaded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).bind(
            mediaRecord.id, mediaRecord.filename, mediaRecord.original_name,
            mediaRecord.mime_type, mediaRecord.size, mediaRecord.width, mediaRecord.height,
            mediaRecord.folder, mediaRecord.r2_key, mediaRecord.public_url,
            mediaRecord.thumbnail_url, mediaRecord.uploaded_by, mediaRecord.uploaded_at
          ).run()
        } catch { /* legacy table absent — non-fatal */ }

        uploadResults.push({
          id: canonicalId,
          filename: mediaRecord.filename,
          originalName: mediaRecord.original_name,
          mimeType: mediaRecord.mime_type,
          size: mediaRecord.size,
          width: mediaRecord.width,
          height: mediaRecord.height,
          r2_key: mediaRecord.r2_key,
          publicUrl: mediaRecord.public_url,
          thumbnailUrl: mediaRecord.thumbnail_url,
          uploadedAt: new Date(mediaRecord.uploaded_at * 1000).toISOString()
        })
      } catch (error) {
        errors.push({
          filename: file.name,
          error: 'Upload failed',
          details: error instanceof Error ? error.message : 'Unknown error'
        })
      }
    }

    // Emit media upload event if any uploads succeeded
    if (uploadResults.length > 0) {
      await emitEvent('media.upload', { count: uploadResults.length })
    }

    return c.json({
      success: uploadResults.length > 0,
      uploaded: uploadResults,
      errors: errors,
      summary: {
        total: files.length,
        successful: uploadResults.length,
        failed: errors.length
      }
    })
  } catch (error) {
    console.error('Multiple upload error:', error)
    return c.json({ error: 'Upload failed' }, 500)
  }
})

// Bulk delete files
apiMediaRoutes.post('/bulk-delete', async (c) => {
  try {
    const user = c.get('user')!
    const body = await c.req.json()
    const fileIds = body.fileIds as string[]
    
    if (!fileIds || !Array.isArray(fileIds) || fileIds.length === 0) {
      return c.json({ error: 'No file IDs provided' }, 400)
    }

    // Limit bulk operations to prevent abuse
    if (fileIds.length > 50) {
      return c.json({ error: 'Too many files selected. Maximum 50 files per operation.' }, 400)
    }

    const results = []
    const errors = []

    const tenantId = getRequestTenant(c)
    const mediaSvc = new MediaDocumentService(c.env.DB, tenantId)

    for (const fileId of fileIds) {
      try {
        const doc = await mediaSvc.getByRootId(fileId)

        if (!doc) {
          errors.push({ fileId, error: 'File not found' })
          continue
        }

        if (doc.ownerId !== user.userId && user.role !== 'admin') {
          errors.push({ fileId, error: 'Permission denied' })
          continue
        }

        const r2Key = (doc.data as Record<string, any>).r2Key as string | undefined
        if (r2Key) {
          try { await c.env.MEDIA_BUCKET.delete(r2Key) } catch (e) { console.warn(`R2 delete failed for ${fileId}:`, e) }
        }

        await mediaSvc.softDeleteRoot(fileId)
        try {
          await c.env.DB.prepare('UPDATE media SET deleted_at = ? WHERE id = ?')
            .bind(Math.floor(Date.now() / 1000), fileId).run()
        } catch { /* R12 */ }

        const d = doc.data as Record<string, any>
        results.push({ fileId, filename: d.originalName ?? d.filename ?? fileId, success: true })
      } catch (error) {
        errors.push({ fileId, error: 'Delete failed', details: error instanceof Error ? error.message : 'Unknown error' })
      }
    }

    // Emit media delete event if any deletes succeeded
    if (results.length > 0) {
      await emitEvent('media.delete', { count: results.length, ids: fileIds })
    }

    return c.json({
      success: results.length > 0,
      deleted: results,
      errors: errors,
      summary: {
        total: fileIds.length,
        successful: results.length,
        failed: errors.length
      }
    })
  } catch (error) {
    console.error('Bulk delete error:', error)
    return c.json({ error: 'Bulk delete failed' }, 500)
  }
})

// Create folder
apiMediaRoutes.post('/create-folder', async (c) => {
  try {
    const body = await c.req.json()
    const folderName = body.folderName as string

    if (!folderName || typeof folderName !== 'string') {
      return c.json({ success: false, error: 'No folder name provided' }, 400)
    }

    // Validate folder name format
    const folderPattern = /^[a-z0-9-_]+$/
    if (!folderPattern.test(folderName)) {
      return c.json({
        success: false,
        error: 'Folder name can only contain lowercase letters, numbers, hyphens, and underscores'
      }, 400)
    }

    // Note: R2 folders are virtual — they appear when files are uploaded to them.
    // Check against document-model records (media_asset documents), falling back
    // gracefully so fresh installs without a legacy `media` table don't error.
    let folderExists = false
    try {
      const existing = await c.env.DB
        .prepare("SELECT COUNT(*) as count FROM documents WHERE type_id = 'media_asset' AND tenant_id = 'default' AND json_extract(data, '$.folder') = ? AND deleted_at IS NULL AND is_current_draft = 1")
        .bind(folderName)
        .first<{ count: number }>()
      folderExists = (existing?.count ?? 0) > 0
    } catch {
      // documents table not yet initialised — treat as no existing folder
    }

    if (folderExists) {
      return c.json({
        success: false,
        error: `Folder "${folderName}" already exists`
      }, 400)
    }

    return c.json({
      success: true,
      message: `Folder "${folderName}" is ready. Upload files to this folder to make it appear in the media library.`,
      folder: folderName,
      note: 'Folders appear automatically when you upload files to them'
    })
  } catch (error) {
    console.error('Create folder error:', error)
    return c.json({ success: false, error: 'Failed to create folder' }, 500)
  }
})

/**
 * Whether a canonical document found at a move's target key, without an
 * explicit association to the legacy row (rootId or recorded legacyMediaId),
 * is corroborated as this asset by its intrinsic metadata. A partially
 * completed move that predates association recording can leave the document
 * pointing at the target key with no legacyMediaId; filename alone does not
 * prove it is this file (a stale/duplicate canonical-only document can share
 * the filename), so size, mime type, and original name must all match the
 * legacy row, the upload time and owner must not contradict it, and it must
 * not be explicitly associated with a different legacy row. Anything less
 * fails closed: the move reports the target as occupied rather than
 * overwriting that document's object and rebinding it to this row.
 */
function targetDocumentCorroborated(
  canonical: { ownerId?: string | null },
  canonicalData: Record<string, any>,
  fileRecord: any,
  filename: string,
): boolean {
  return (
    canonicalData.legacyMediaId == null &&
    canonicalData.filename != null &&
    canonicalData.filename === (fileRecord.filename || filename) &&
    typeof canonicalData.size === 'number' &&
    typeof fileRecord.size === 'number' &&
    canonicalData.size === fileRecord.size &&
    canonicalData.mimeType != null &&
    fileRecord.mime_type != null &&
    canonicalData.mimeType === fileRecord.mime_type &&
    canonicalData.originalName != null &&
    fileRecord.original_name != null &&
    canonicalData.originalName === fileRecord.original_name &&
    (canonicalData.uploadedAt == null ||
      fileRecord.uploaded_at == null ||
      canonicalData.uploadedAt === fileRecord.uploaded_at) &&
    (canonical.ownerId == null ||
      fileRecord.uploaded_by == null ||
      canonical.ownerId === fileRecord.uploaded_by)
  )
}

/**
 * Whether an object already at a move's target key is corroborated as the
 * copy an earlier attempt of this move made: the copy step stamps movedBy
 * and preserves the upload metadata, so require that stamp plus matching
 * size, original name, and uploader against the legacy row. An orphan or
 * unrelated object at the target (no move stamp, or another file's
 * metadata) is not proof this asset lives there.
 */
function targetObjectCorroborated(existing: any, fileRecord: any): boolean {
  const custom = existing?.customMetadata ?? {}
  const http = existing?.httpMetadata ?? {}
  return (
    typeof custom.movedBy === 'string' &&
    custom.movedBy.length > 0 &&
    typeof existing?.size === 'number' &&
    typeof fileRecord.size === 'number' &&
    existing.size === fileRecord.size &&
    custom.originalName != null &&
    fileRecord.original_name != null &&
    custom.originalName === fileRecord.original_name &&
    custom.uploadedBy != null &&
    fileRecord.uploaded_by != null &&
    custom.uploadedBy === fileRecord.uploaded_by &&
    (http.contentType == null || fileRecord.mime_type == null || http.contentType === fileRecord.mime_type)
  )
}

// Bulk move files to folder
apiMediaRoutes.post('/bulk-move', async (c) => {
  try {
    const user = c.get('user')!
    const body = await c.req.json()
    const fileIds = body.fileIds as string[]
    const targetFolder = body.folder as string

    if (!fileIds || !Array.isArray(fileIds) || fileIds.length === 0) {
      return c.json({ error: 'No file IDs provided' }, 400)
    }

    if (!targetFolder || typeof targetFolder !== 'string') {
      return c.json({ error: 'No target folder provided' }, 400)
    }

    // Limit bulk operations to prevent abuse
    if (fileIds.length > 50) {
      return c.json({ error: 'Too many files selected. Maximum 50 files per operation.' }, 400)
    }

    const results = []
    const errors = []
    const mediaSvc = new MediaDocumentService(c.env.DB, getRequestTenant(c))

    for (const fileId of fileIds) {
      try {
        // Get file record
        const stmt = c.env.DB.prepare('SELECT * FROM media WHERE id = ? AND deleted_at IS NULL')
        const fileRecord = await stmt.bind(fileId).first() as any

        if (!fileRecord) {
          errors.push({ fileId, error: 'File not found' })
          continue
        }

        // Check permissions (only allow move by uploader or admin)
        if (fileRecord.uploaded_by !== user.userId && user.role !== 'admin') {
          errors.push({ fileId, error: 'Permission denied' })
          continue
        }

        const oldR2Key = fileRecord.r2_key
        const filename = oldR2Key.split('/').pop() || fileRecord.filename
        const newR2Key = `${targetFolder}/${filename}`
        // Seed for the canonical document's immutable upload time, in case its
        // payload predates that field (backfilled assets).
        const seedUploadedAt = typeof fileRecord.uploaded_at === 'number' ? fileRecord.uploaded_at : undefined

        // Resolve the canonical media_asset document BEFORE mutating anything.
        // Its rootId is not reliably the legacy row id (the legacy backfill
        // generates a fresh rootId), and after a partially completed move it
        // may point at either the old or the new key — matching on both keeps
        // the association recoverable so a retry can reconcile it. A null
        // result is a genuine legacy-only row; a lookup failure is an error,
        // not something to silently move past.
        let resolution
        try {
          resolution = await mediaSvc.resolveCanonicalForLegacy(fileId, [oldR2Key, newR2Key], fileRecord.filename || filename)
        } catch (error) {
          errors.push({
            fileId,
            error: 'Failed to resolve media document',
            details: error instanceof Error ? error.message : 'Unknown error'
          })
          continue
        }
        const canonical = resolution.document
        const canonicalData = (canonical?.data ?? {}) as Record<string, any>
        // Explicit association with this legacy row: dual-write rootId, or
        // the legacyMediaId recorded by the backfill / an earlier sync.
        const associated =
          canonical != null && (canonical.rootId === fileId || canonicalData.legacyMediaId === fileId)
        const canonicalAtTarget =
          canonical != null && canonicalData.r2Key === newR2Key && newR2Key !== oldR2Key

        // A document explicitly associated with a different legacy row is
        // another asset, however it was matched (key or filename); claiming
        // it would rebind it. Fail closed instead of guessing.
        if (canonical && !associated && canonicalData.legacyMediaId != null) {
          errors.push({ fileId, error: 'Media document is associated with another file; cannot reconcile' })
          continue
        }

        // A document matched without an association and not by the legacy
        // row's own key (filename-only, or by the target key) must not be
        // claimed when another legacy row shares the filename: the
        // association would be a guess between two assets.
        let hasNamesake = false
        if (canonical && !associated && canonicalData.r2Key !== oldR2Key && fileRecord.filename) {
          const namesake = await c.env.DB
            .prepare('SELECT id FROM media WHERE filename = ? AND id != ? AND deleted_at IS NULL')
            .bind(fileRecord.filename, fileId)
            .first() as any
          hasNamesake = Boolean(namesake)
        }
        // A target-key document with no explicit association is only this
        // file's document awaiting reconciliation when its intrinsic
        // metadata corroborates the legacy row (see
        // targetDocumentCorroborated) and no namesake makes it ambiguous.
        // Otherwise it is another asset occupying the target: never
        // overwrite its object or rebind it to this row.
        const targetCorroborated =
          canonicalAtTarget &&
          !associated &&
          !hasNamesake &&
          targetDocumentCorroborated(canonical!, canonicalData, fileRecord, filename)
        if (canonicalAtTarget && !associated && !targetCorroborated) {
          errors.push({ fileId, error: 'A file already exists at the target location' })
          continue
        }
        if (hasNamesake && canonical && canonicalData.r2Key !== newR2Key) {
          errors.push({ fileId, error: 'Multiple files share this filename; cannot reconcile media document' })
          continue
        }

        // Already in the target folder: still reconcile a canonical document
        // left stale by an earlier partial move instead of blindly skipping.
        if (fileRecord.folder === targetFolder) {
          if (canonical && (canonicalData.r2Key !== oldR2Key || canonicalData.folder !== targetFolder || (canonical.rootId !== fileId && canonicalData.legacyMediaId !== fileId))) {
            try {
              await mediaSvc.updateLocation(
                canonical.rootId,
                { folder: targetFolder, r2Key: oldR2Key, uploadedAt: seedUploadedAt, legacyId: fileId },
                user.userId,
              )
            } catch (error) {
              errors.push({
                fileId,
                error: 'Failed to sync media document',
                details: error instanceof Error ? error.message : 'Unknown error'
              })
              continue
            }
          }
          results.push({
            fileId,
            filename: fileRecord.original_name,
            success: true,
            skipped: true
          })
          continue
        }

        // Never overwrite another file's object at the target key: a legacy
        // row there, or any canonical document there other than the one
        // being reconciled (which the checks above have associated or
        // corroborated), means the target is occupied.
        const occupant = await c.env.DB
          .prepare('SELECT id FROM media WHERE r2_key = ? AND id != ? AND deleted_at IS NULL')
          .bind(newR2Key, fileId)
          .first() as any
        const otherTargetDocument = resolution.keyDocuments.some(
          doc => (doc.data as Record<string, any>).r2Key === newR2Key && doc.rootId !== canonical?.rootId,
        )
        if (occupant || otherTargetDocument) {
          errors.push({ fileId, error: 'A file already exists at the target location' })
          continue
        }

        // Copy file to new location in R2. On a retry after the old object
        // was already deleted, the copy at the new key is the surviving one
        // — but only accept it when it is proven to belong to this asset:
        // the canonical document already points at the target key and is
        // associated/corroborated, or the object's move metadata
        // corroborates the legacy row (legacy-only rows have no document).
        // An unproven object at the target is left untouched and reported
        // as occupying the target, never attached to this row.
        try {
          const object = await c.env.MEDIA_BUCKET.get(oldR2Key)
          const existingTarget = typeof c.env.MEDIA_BUCKET.head === 'function'
            ? await c.env.MEDIA_BUCKET.head(newR2Key)
            : null
          if (object) {
            // An object already at the target with no document/legacy row
            // there is either this move's earlier copy (retry after the
            // canonical sync failed) or an orphan. Only overwrite it when
            // it is proven to be that copy — or when the canonical
            // document already points at the target, making it this
            // asset's surviving object.
            if (
              existingTarget &&
              !canonicalAtTarget &&
              !targetObjectCorroborated(existingTarget, fileRecord)
            ) {
              errors.push({ fileId, error: 'A file already exists at the target location' })
              continue
            }
            await c.env.MEDIA_BUCKET.put(newR2Key, object.body, {
              httpMetadata: object.httpMetadata,
              customMetadata: {
                ...object.customMetadata,
                movedBy: user.userId,
                movedAt: new Date().toISOString()
              }
            })
          } else {
            const existing = existingTarget ?? (typeof c.env.MEDIA_BUCKET.head === 'function' ? null : await c.env.MEDIA_BUCKET.get(newR2Key))
            if (!existing) {
              errors.push({ fileId, error: 'File not found in storage' })
              continue
            }
            const canonicalProvesTarget = canonicalAtTarget && (associated || targetCorroborated)
            if (!canonicalProvesTarget && !targetObjectCorroborated(existing, fileRecord)) {
              errors.push({ fileId, error: 'A file already exists at the target location' })
              continue
            }
          }
        } catch (error) {
          console.warn(`Failed to move file in R2 for file ${fileId}:`, error)
          errors.push({ fileId, error: 'Failed to move file in storage' })
          continue
        }

        // Sync the canonical document BEFORE deleting the old object or
        // updating the legacy row: admin views derive URLs from its r2Key.
        // If this fails, the legacy row and old object are untouched, the
        // failure is reported, and retrying the same move re-resolves the
        // document (by old key, or by new key if it did get synced) and
        // completes the remaining steps.
        if (canonical && (canonicalData.r2Key !== newR2Key || canonicalData.folder !== targetFolder || (canonical.rootId !== fileId && canonicalData.legacyMediaId !== fileId))) {
          try {
            await mediaSvc.updateLocation(
              canonical.rootId,
              { folder: targetFolder, r2Key: newR2Key, uploadedAt: seedUploadedAt, legacyId: fileId },
              user.userId,
            )
          } catch (error) {
            errors.push({
              fileId,
              error: 'Failed to sync media document',
              details: error instanceof Error ? error.message : 'Unknown error'
            })
            continue
          }
        }

        // Delete the old object. A failure here is reported and leaves the
        // legacy row on the old key, so a retry re-copies, re-syncs (already
        // at the new key, so a no-op), and retries the delete.
        if (oldR2Key !== newR2Key) {
          try {
            await c.env.MEDIA_BUCKET.delete(oldR2Key)
          } catch (error) {
            console.warn(`Failed to delete old R2 object for file ${fileId}:`, error)
            errors.push({ fileId, error: 'Failed to delete old file in storage' })
            continue
          }
        }

        // Update the legacy row last. If this fails, a retry finds the
        // canonical document by the new key, sees the surviving copy there,
        // and only has this update left to redo.
        const newPublicUrl = buildMediaPublicUrl(c.env, newR2Key)
        const updateStmt = c.env.DB.prepare(`
          UPDATE media
          SET folder = ?, r2_key = ?, public_url = ?, updated_at = ?
          WHERE id = ?
        `)
        await updateStmt.bind(
          targetFolder,
          newR2Key,
          newPublicUrl,
          Math.floor(Date.now() / 1000),
          fileId
        ).run()

        results.push({
          fileId,
          filename: fileRecord.original_name,
          success: true,
          skipped: false
        })
      } catch (error) {
        errors.push({
          fileId,
          error: 'Move failed',
          details: error instanceof Error ? error.message : 'Unknown error'
        })
      }
    }

    // Emit media move event if any moves succeeded
    if (results.length > 0) {
      await emitEvent('media.move', { count: results.length, targetFolder, ids: fileIds })
    }

    return c.json({
      success: results.length > 0,
      moved: results,
      errors: errors,
      summary: {
        total: fileIds.length,
        successful: results.length,
        failed: errors.length
      }
    })
  } catch (error) {
    console.error('Bulk move error:', error)
    return c.json({ error: 'Bulk move failed' }, 500)
  }
})

// Delete file
apiMediaRoutes.delete('/:id', async (c) => {
  try {
    const user = c.get('user')!
    const rootId = c.req.param('id')
    const tenantId = getRequestTenant(c)

    const mediaSvc = new MediaDocumentService(c.env.DB, tenantId)
    const doc = await mediaSvc.getByRootId(rootId)

    if (!doc) {
      return c.json({ error: 'File not found' }, 404)
    }

    if (doc.ownerId !== user.userId && user.role !== 'admin') {
      return c.json({ error: 'Permission denied' }, 403)
    }

    const r2Key = (doc.data as Record<string, any>).r2Key as string | undefined
    if (r2Key) {
      try { await c.env.MEDIA_BUCKET.delete(r2Key) } catch (e) { console.warn('R2 delete failed:', e) }
    }

    await mediaSvc.softDeleteRoot(rootId)
    try {
      await c.env.DB.prepare('UPDATE media SET deleted_at = ? WHERE id = ?')
        .bind(Math.floor(Date.now() / 1000), rootId).run()
    } catch { /* R12 legacy row may not exist */ }

    await emitEvent('media.delete', { id: rootId })
    return c.json({ success: true, message: 'File deleted successfully' })
  } catch (error) {
    console.error('Delete error:', error)
    return c.json({ error: 'Delete failed' }, 500)
  }
})

// Update file metadata
apiMediaRoutes.patch('/:id', async (c) => {
  try {
    const user = c.get('user')!
    const rootId = c.req.param('id')
    const body = await c.req.json()
    const tenantId = getRequestTenant(c)

    const mediaSvc = new MediaDocumentService(c.env.DB, tenantId)
    const doc = await mediaSvc.getByRootId(rootId)

    if (!doc) {
      return c.json({ error: 'File not found' }, 404)
    }

    if (doc.ownerId !== user.userId && user.role !== 'admin') {
      return c.json({ error: 'Permission denied' }, 403)
    }

    const { alt, caption, tags } = body as { alt?: string; caption?: string; tags?: string[] }
    const meta: { alt?: string | null; caption?: string | null; tags?: string[] } = {}
    if (alt !== undefined) meta.alt = alt ?? null
    if (caption !== undefined) meta.caption = caption ?? null
    if (tags !== undefined) meta.tags = Array.isArray(tags) ? tags : []

    if (Object.keys(meta).length === 0) {
      return c.json({ error: 'No valid fields to update' }, 400)
    }

    await mediaSvc.updateMetadata(rootId, meta, user.userId)

    // R12: keep legacy media row in sync
    try {
      const legacyUpdates: string[] = []
      const legacyValues: unknown[] = []
      if (meta.alt !== undefined) { legacyUpdates.push('alt = ?'); legacyValues.push(meta.alt) }
      if (meta.caption !== undefined) { legacyUpdates.push('caption = ?'); legacyValues.push(meta.caption) }
      if (meta.tags !== undefined) { legacyUpdates.push('tags = ?'); legacyValues.push(JSON.stringify(meta.tags)) }
      if (legacyUpdates.length > 0) {
        legacyUpdates.push('updated_at = ?')
        legacyValues.push(Math.floor(Date.now() / 1000), rootId)
        await c.env.DB.prepare(`UPDATE media SET ${legacyUpdates.join(', ')} WHERE id = ?`).bind(...legacyValues).run()
      }
    } catch { /* R12 */ }

    await emitEvent('media.update', { id: rootId })
    return c.json({ success: true, message: 'File updated successfully' })
  } catch (error) {
    console.error('Update error:', error)
    return c.json({ error: 'Update failed' }, 500)
  }
})

// Helper function to extract image dimensions
async function getImageDimensions(arrayBuffer: ArrayBuffer): Promise<{ width: number; height: number }> {
  // This is a simplified implementation
  // In a real-world scenario, you'd use a proper image processing library
  const uint8Array = new Uint8Array(arrayBuffer)
  
  // Check for JPEG
  if (uint8Array[0] === 0xFF && uint8Array[1] === 0xD8) {
    return getJPEGDimensions(uint8Array)
  }
  
  // Check for PNG
  if (uint8Array[0] === 0x89 && uint8Array[1] === 0x50 && uint8Array[2] === 0x4E && uint8Array[3] === 0x47) {
    return getPNGDimensions(uint8Array)
  }
  
  // Default fallback
  return { width: 0, height: 0 }
}

function getJPEGDimensions(uint8Array: Uint8Array): { width: number; height: number } {
  let i = 2
  while (i < uint8Array.length) {
    if (i + 8 >= uint8Array.length) break
    if (uint8Array[i] === 0xFF && uint8Array[i + 1] === 0xC0) {
      if (i + 8 < uint8Array.length) {
        return {
          height: (uint8Array[i + 5]! << 8) | uint8Array[i + 6]!,
          width: (uint8Array[i + 7]! << 8) | uint8Array[i + 8]!
        }
      }
    }
    if (i + 3 < uint8Array.length) {
      i += 2 + ((uint8Array[i + 2]! << 8) | uint8Array[i + 3]!)
    } else {
      break
    }
  }
  return { width: 0, height: 0 }
}

function getPNGDimensions(uint8Array: Uint8Array): { width: number; height: number } {
  if (uint8Array.length < 24) {
    return { width: 0, height: 0 }
  }
  return {
    width: (uint8Array[16]! << 24) | (uint8Array[17]! << 16) | (uint8Array[18]! << 8) | uint8Array[19]!,
    height: (uint8Array[20]! << 24) | (uint8Array[21]! << 16) | (uint8Array[22]! << 8) | uint8Array[23]!
  }
}

export default apiMediaRoutes
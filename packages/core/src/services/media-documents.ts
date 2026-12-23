import { D1Database } from '@cloudflare/workers-types'
import type { Document, QueryableField } from '../schemas/document'
import { DocumentsService } from './documents'
import { DocumentRepository } from './document-repository'
import { createDocumentSchema } from '../schemas/document'

// Media as documents (Phase 6). File bytes stay in R2; metadata becomes a `media_asset` document.
// The document payload stores only intrinsic facts (r2Key, dimensions, mime…) — NOT publicUrl/
// thumbnailUrl, which are DERIVED at read time so the URL/transform strategy can change without
// rewriting stored data. The adapters below reproduce the legacy `media` row + MediaFile view-model
// shapes so existing consumers keep working.

export interface MediaUploadMeta {
  filename: string
  originalName: string
  mimeType: string
  size: number
  width?: number | null
  height?: number | null
  folder: string
  r2Key: string
  alt?: string
  caption?: string
  tags?: string[]
}

export interface MediaUrlOptions {
  /**
   * Configured public base for media URLs (the `MEDIA_PUBLIC_BASE` binding), e.g.
   * 'https://cdn.example.com/media' or the root-relative '/media'. When set (non-blank)
   * it takes precedence over `r2PublicHost` and the default `/files/` route, so media
   * can be served from a custom domain, CDN, or Worker route while the R2 bucket
   * itself stays private.
   */
  publicBase?: string
  /** R2 public host, e.g. 'pub-xxxx.r2.dev' (matches the upload path's publicUrl). */
  r2PublicHost?: string
  /** Cloudflare Images account id for thumbnail delivery. */
  imagesAccountId?: string
}

// media_asset queryable fields — mirror migration 043 (q_media_*) + the document type registration.
export const MEDIA_QUERYABLE: QueryableField[] = [
  { name: 'mimeType', kind: 'scalar', type: 'text', column: 'q_media_mime' },
  { name: 'folder', kind: 'scalar', type: 'text', column: 'q_media_folder' },
  { name: 'size', kind: 'scalar', type: 'integer', column: 'q_media_size' },
  { name: 'tags', kind: 'facet', type: 'text' },
]

function joinPublicBase(base: string, r2Key: string): string {
  // Trim trailing slashes on the base only. The stored r2Key is preserved
  // exactly (including any leading slash, e.g. an upload with folder='/uploads'
  // stores '/uploads/<file>'): stripping it would address a different R2 object.
  // A base of '/' collapses to '/<r2Key>'.
  return `${base.trim().replace(/\/+$/, '')}/${r2Key}`
}

/**
 * Whether any content string references the given R2 key. Cleanup must not
 * delete a file still referenced from content, whatever base its stored URL
 * was built with — the legacy `/files/<key>` route, a configured
 * MEDIA_PUBLIC_BASE (CDN/custom domain/Worker route), or the r2.dev URL — so
 * match on the key as a path suffix (`/<key>`) rather than one known prefix.
 * A bare quoted key (a field storing the key itself) also counts. Callers
 * should exclude the media_asset documents themselves, whose payload contains
 * their own r2Key. False positives only keep a file; false negatives delete
 * a used one, so err towards keeping.
 */
export function isR2KeyReferenced(content: string[], r2Key: string): boolean {
  return findReferencedR2Keys(content, [r2Key]).has(r2Key)
}

/**
 * Which of `r2Keys` are referenced by any content string, using the same
 * matching rules as {@link isR2KeyReferenced}. Cleanup checks every media
 * file against every document, so this builds one Aho-Corasick automaton over
 * all key patterns (`/<key>`, `"<key>"`, `'<key>'`, raw and URI-encoded) and
 * scans each content string exactly once, instead of rescanning all content
 * per media file. Each string is scanned separately, so a reference split
 * across two documents never matches.
 */
export function findReferencedR2Keys(content: string[], r2Keys: Iterable<string>): Set<string> {
  const keys = [...new Set(r2Keys)].filter(Boolean)
  const referenced = new Set<string>()
  if (keys.length === 0 || content.length === 0) return referenced

  // Trie nodes: transitions, failure link, and keys whose pattern ends here
  // (including via failure links, merged in during construction).
  const next: Array<Map<string, number>> = [new Map()]
  const fail: number[] = [0]
  const output: string[][] = [[]]
  const addNode = (): number => {
    next.push(new Map())
    fail.push(0)
    output.push([])
    return next.length - 1
  }

  for (const r2Key of keys) {
    for (const variant of new Set([r2Key, encodeURI(r2Key)])) {
      for (const pattern of [`/${variant}`, `"${variant}"`, `'${variant}'`]) {
        let node = 0
        for (let i = 0; i < pattern.length; i++) {
          const ch = pattern[i]!
          let child = next[node]!.get(ch)
          if (child === undefined) {
            child = addNode()
            next[node]!.set(ch, child)
          }
          node = child
        }
        if (!output[node]!.includes(r2Key)) output[node]!.push(r2Key)
      }
    }
  }

  // Failure links, breadth-first so a node's link is final before its children.
  const queue: number[] = []
  for (const child of next[0]!.values()) queue.push(child)
  for (let head = 0; head < queue.length; head++) {
    const node = queue[head]!
    for (const [ch, child] of next[node]!) {
      let fallback = fail[node]!
      while (fallback !== 0 && !next[fallback]!.has(ch)) fallback = fail[fallback]!
      const failChild = next[fallback]!.get(ch) ?? 0
      fail[child] = failChild === child ? 0 : failChild
      for (const key of output[fail[child]!]!) {
        if (!output[child]!.includes(key)) output[child]!.push(key)
      }
      queue.push(child)
    }
  }

  for (const text of content) {
    let node = 0
    for (let i = 0; i < text.length; i++) {
      const ch = text[i]!
      while (node !== 0 && !next[node]!.has(ch)) node = fail[node]!
      node = next[node]!.get(ch) ?? 0
      for (const key of output[node]!) referenced.add(key)
      if (referenced.size === keys.length) return referenced
    }
  }
  return referenced
}

/**
 * Build the public URL for a stored media object on the media-API path.
 *
 * When the `MEDIA_PUBLIC_BASE` binding is set, the URL is
 * `${MEDIA_PUBLIC_BASE}/${r2Key}` — serve media from a custom domain, CDN, or a
 * Worker route while keeping the R2 bucket private. When it is unset or blank the
 * historical default is preserved: the bucket's r2.dev development URL
 * (`https://pub-<BUCKET_NAME>.r2.dev/<r2Key>`).
 */
export function buildMediaPublicUrl(
  env: { MEDIA_PUBLIC_BASE?: string; BUCKET_NAME?: string },
  r2Key: string,
): string {
  if (env.MEDIA_PUBLIC_BASE?.trim()) return joinPublicBase(env.MEDIA_PUBLIC_BASE, r2Key)
  const bucketName = env.BUCKET_NAME || 'sonicjs-media-dev'
  return `https://pub-${bucketName}.r2.dev/${r2Key}`
}

export function deriveMediaPublicUrl(r2Key: string, opts: MediaUrlOptions = {}): string {
  // A configured MEDIA_PUBLIC_BASE wins so derived URLs match the upload path.
  // Otherwise the default matches the admin media library's serving route
  // (/files/<r2Key>); pass r2PublicHost for the public R2 domain instead.
  if (opts.publicBase?.trim()) return joinPublicBase(opts.publicBase, r2Key)
  return opts.r2PublicHost ? `https://${opts.r2PublicHost.replace(/\/+$/, '')}/${r2Key}` : `/files/${r2Key}`
}

export function deriveMediaThumbnailUrl(r2Key: string, mimeType: string, opts: MediaUrlOptions = {}): string | null {
  return mimeType.startsWith('image/') && opts.imagesAccountId
    ? `https://imagedelivery.net/${opts.imagesAccountId}/${r2Key}/thumbnail`
    : null
}

function formatFileSize(bytes: number): string {
  if (!bytes) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  return `${(bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1)} ${units[i]}`
}

/** Map a media_asset document to the legacy `media` table row shape (URLs derived). */
export function mediaDocToRecord(doc: Document, opts: MediaUrlOptions = {}) {
  const d = doc.data as Record<string, any>
  return {
    id: doc.rootId,
    filename: d.filename ?? '',
    original_name: d.originalName ?? d.filename ?? '',
    mime_type: d.mimeType ?? '',
    size: d.size ?? 0,
    width: d.width ?? null,
    height: d.height ?? null,
    folder: d.folder ?? 'uploads',
    r2_key: d.r2Key ?? '',
    public_url: deriveMediaPublicUrl(d.r2Key ?? '', opts),
    thumbnail_url: deriveMediaThumbnailUrl(d.r2Key ?? '', d.mimeType ?? '', opts),
    alt: d.alt ?? null,
    caption: d.caption ?? null,
    tags: Array.isArray(d.tags) ? d.tags : [],
    uploaded_by: doc.ownerId ?? doc.createdBy ?? null,
    uploaded_at: doc.createdAt,
    updated_at: doc.updatedAt,
  }
}

/** Map a media_asset document to the MediaFile view-model used by the media grid. */
export function mediaDocToFile(doc: Document, opts: MediaUrlOptions = {}) {
  const d = doc.data as Record<string, any>
  const mime = d.mimeType ?? ''
  const iso = new Date((doc.createdAt ?? 0) * 1000).toISOString()
  return {
    id: doc.rootId,
    filename: d.filename ?? '',
    original_name: d.originalName ?? d.filename ?? '',
    mime_type: mime,
    size: d.size ?? 0,
    public_url: deriveMediaPublicUrl(d.r2Key ?? '', opts),
    thumbnail_url: deriveMediaThumbnailUrl(d.r2Key ?? '', mime, opts) ?? undefined,
    alt: d.alt ?? undefined,
    caption: d.caption ?? undefined,
    tags: Array.isArray(d.tags) ? d.tags : [],
    uploaded_at: iso,
    fileSize: formatFileSize(d.size ?? 0),
    uploadedAt: iso,
    isImage: mime.startsWith('image/'),
    isVideo: mime.startsWith('video/'),
    isDocument: !mime.startsWith('image/') && !mime.startsWith('video/'),
  }
}

function rowToMinimalDoc(row: Record<string, any>): Document {
  return {
    id: row.id,
    rootId: row.root_id,
    typeId: row.type_id,
    data: typeof row.data === 'string' ? JSON.parse(row.data) : (row.data ?? {}),
    ownerId: row.owner_id ?? null,
    createdBy: row.created_by ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  } as unknown as Document
}

export interface MediaListOptions {
  folder?: string
  type?: 'all' | 'images' | 'videos' | 'documents' | string
  limit?: number
  offset?: number
  search?: string
}

export interface MediaListResult {
  files: Document[]
  total: number
  folders: Array<{ folder: string; count: number; totalSize: number }>
  types: Array<{ type: string; count: number }>
}

export interface MediaDeleteImpact {
  canHardDelete: boolean
  strongRefs: Array<{ fromDocumentId: string; fieldName: string }>
  weakRefs: Array<{ fromDocumentId: string; fieldName: string }>
}

export class MediaDocumentService {
  constructor(private db: D1Database, private tenantId = 'default') {}

  /** Create a media_asset document from R2 upload metadata. Published-on-create (immediately usable). */
  async createFromUpload(meta: MediaUploadMeta, createdBy?: string): Promise<Document> {
    const svc = new DocumentsService(this.db, { queryableFields: MEDIA_QUERYABLE, tenantId: this.tenantId, maxVersionsPerRoot: 5 })
    return svc.create(
      createDocumentSchema.parse({
        typeId: 'media_asset',
        tenantId: this.tenantId,
        locale: 'default',
        title: meta.originalName || meta.filename,
        data: {
          filename: meta.filename,
          originalName: meta.originalName,
          mimeType: meta.mimeType,
          size: meta.size,
          width: meta.width ?? null,
          height: meta.height ?? null,
          folder: meta.folder,
          r2Key: meta.r2Key,
          alt: meta.alt ?? '',
          caption: meta.caption ?? '',
          tags: meta.tags ?? [],
        },
        ownerId: createdBy ?? null,
        publishOnCreate: true,
      }),
      createdBy,
    )
  }

  /**
   * Media library list sourced from media_asset documents — folder/type filters + folder/type
   * aggregations all run off the q_media_* generated columns (the same shape the legacy `media` query
   * used). Building block for flipping the admin media library reads to documents.
   */
  async list(opts: MediaListOptions = {}): Promise<MediaListResult> {
    const limit = Math.min(opts.limit ?? 24, 200)
    const offset = opts.offset ?? 0
    const base = "type_id = 'media_asset' AND tenant_id = ? AND is_current_draft = 1 AND deleted_at IS NULL"

    const where = [base]
    const params: (string | number)[] = [this.tenantId]
    if (opts.folder && opts.folder !== 'all') {
      where.push('q_media_folder = ?')
      params.push(opts.folder)
    }
    if (opts.type && opts.type !== 'all') {
      if (opts.type === 'images') where.push("q_media_mime LIKE 'image/%'")
      else if (opts.type === 'videos') where.push("q_media_mime LIKE 'video/%'")
      else if (opts.type === 'documents') where.push("q_media_mime IN ('application/pdf', 'text/plain', 'application/msword')")
    }
    if (opts.search?.trim()) {
      const term = `%${opts.search.trim()}%`
      where.push("(json_extract(data, '$.filename') LIKE ? OR json_extract(data, '$.originalName') LIKE ? OR json_extract(data, '$.alt') LIKE ?)")
      params.push(term, term, term)
    }

    const [listed, countResult] = await Promise.all([
      this.db
        .prepare(`SELECT * FROM documents WHERE ${where.join(' AND ')} ORDER BY updated_at DESC LIMIT ? OFFSET ?`)
        .bind(...params, limit, offset)
        .all<Record<string, any>>(),
      this.db
        .prepare(`SELECT COUNT(*) AS total FROM documents WHERE ${where.join(' AND ')}`)
        .bind(...params)
        .first<{ total: number }>(),
    ])
    const files = (listed.results ?? []).map(rowToMinimalDoc)
    const total = countResult?.total ?? 0

    // Aggregations cover ALL media (not the folder/type-filtered page), matching the legacy sidebar.
    const folderAgg = await this.db
      .prepare(`SELECT q_media_folder AS folder, COUNT(*) AS count, SUM(q_media_size) AS totalSize FROM documents WHERE ${base} GROUP BY q_media_folder ORDER BY q_media_folder`)
      .bind(this.tenantId)
      .all<{ folder: string; count: number; totalSize: number }>()
    const typeAgg = await this.db
      .prepare(`SELECT CASE WHEN q_media_mime LIKE 'image/%' THEN 'images' WHEN q_media_mime LIKE 'video/%' THEN 'videos' WHEN q_media_mime IN ('application/pdf', 'text/plain') THEN 'documents' ELSE 'other' END AS type, COUNT(*) AS count FROM documents WHERE ${base} GROUP BY type`)
      .bind(this.tenantId)
      .all<{ type: string; count: number }>()

    return {
      files,
      total,
      folders: (folderAgg.results ?? []).map(f => ({ folder: f.folder, count: f.count, totalSize: f.totalSize ?? 0 })),
      types: (typeAgg.results ?? []).map(t => ({ type: t.type, count: t.count })),
    }
  }

  /** Fetch current draft of a single media_asset by rootId. Returns null if not found. */
  async getByRootId(rootId: string): Promise<Document | null> {
    const row = await this.db
      .prepare("SELECT * FROM documents WHERE root_id = ? AND tenant_id = ? AND type_id = 'media_asset' AND is_current_draft = 1 AND deleted_at IS NULL")
      .bind(rootId, this.tenantId)
      .first<Record<string, any>>()
    return row ? rowToMinimalDoc(row) : null
  }

  /** Soft-delete all version rows for a media_asset root (sets deleted_at; excludes from list). */
  async softDeleteRoot(rootId: string): Promise<void> {
    const now = Math.floor(Date.now() / 1000)
    await this.db
      .prepare('UPDATE documents SET deleted_at = ?, updated_at = ? WHERE root_id = ? AND tenant_id = ?')
      .bind(now, now, rootId, this.tenantId)
      .run()
    // Raw deleted_at UPDATE bypasses DocumentProjection — deindex FTS so the deleted asset leaves
    // public search. media_asset carries baseGrants.public:['read'], so it's reachable there.
    await this.db
      .prepare('DELETE FROM documents_fts WHERE document_id IN (SELECT id FROM documents WHERE root_id = ? AND tenant_id = ?)')
      .bind(rootId, this.tenantId)
      .run()
  }

  /** Update alt/caption/tags on a media_asset document (saveDraft + publish atomically). */
  async updateMetadata(
    rootId: string,
    meta: { alt?: string | null; caption?: string | null; tags?: string[] },
    updatedBy?: string,
  ): Promise<Document> {
    const svc = new DocumentsService(this.db, { queryableFields: MEDIA_QUERYABLE, tenantId: this.tenantId, maxVersionsPerRoot: 5 })
    const newDraft = await svc.saveDraft(rootId, { data: meta }, updatedBy)
    return svc.publish(newDraft.id, updatedBy)
  }

  /** Update folder/r2Key on a media_asset document after a bulk move (saveDraft + publish). */
  async updateLocation(
    rootId: string,
    loc: { folder: string; r2Key: string },
    updatedBy?: string,
  ): Promise<Document> {
    const svc = new DocumentsService(this.db, { queryableFields: MEDIA_QUERYABLE, tenantId: this.tenantId, maxVersionsPerRoot: 5 })
    const newDraft = await svc.saveDraft(rootId, { data: loc }, updatedBy)
    return svc.publish(newDraft.id, updatedBy)
  }

  /** Reference-aware delete: strong inbound references block hard-delete (offer archive instead). */
  async getDeleteImpact(mediaRootId: string): Promise<MediaDeleteImpact> {
    const refs = await new DocumentRepository(this.db, this.tenantId).getInboundReferences(mediaRootId)
    const strongRefs = refs.filter(r => r.refStrength === 'strong').map(r => ({ fromDocumentId: r.fromDocumentId, fieldName: r.fieldName }))
    const weakRefs = refs.filter(r => r.refStrength !== 'strong').map(r => ({ fromDocumentId: r.fromDocumentId, fieldName: r.fieldName }))
    return { canHardDelete: strongRefs.length === 0, strongRefs, weakRefs }
  }
}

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
  /**
   * Original upload time, epoch SECONDS. Set by the legacy backfill so a
   * mirrored asset keeps its real upload time instead of the backfill time;
   * defaults to now for a fresh upload. Stored in the document payload
   * because a document revision's created_at resets on every saveDraft.
   */
  uploadedAt?: number
  /**
   * Legacy `media` row id this document mirrors. Set by the legacy backfill,
   * whose document gets a freshly generated rootId, so later reconciliation
   * (bulk move, cleanup) can match on the explicit association instead of
   * guessing from the r2Key/filename. Uploads dual-write with
   * rootId === legacy id and do not need it.
   */
  legacyMediaId?: string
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
  const trimmed = base.trim().replace(/\/+$/, '')
  // A root base ('/') collapses to '/<r2Key>'. Joining naively would produce
  // '//uploads/<file>' for a leading-slash key, which browsers read as a
  // network-path reference (host 'uploads'), not a same-origin path.
  if (!trimmed) return r2Key.startsWith('/') ? r2Key : `/${r2Key}`
  return `${trimmed}/${r2Key}`
}

/**
 * Whether any content string references the given R2 key. Cleanup must not
 * delete a file still referenced from content, whatever base its stored URL
 * was built with — the legacy `/files/<key>` route, a configured
 * MEDIA_PUBLIC_BASE (CDN/custom domain/Worker route), or the r2.dev URL — so
 * match on the key as a path suffix (`/<key>`) rather than one known prefix.
 * A bare quoted key (a field storing the key itself) also counts. The match
 * must be a complete key: `/files/uploads/a.jpg/b.jpg` references the longer
 * object, not `uploads/a.jpg`, so a path-continuing character after the key
 * (another segment, a longer filename) disqualifies it, while a query string
 * or fragment (`?v=1`, `#x`) still counts. Callers should exclude the
 * media_asset documents themselves, whose payload contains their own r2Key.
 * False positives only keep a file; false negatives delete a used one, so err
 * towards keeping.
 */
export function isR2KeyReferenced(content: string[], r2Key: string): boolean {
  return findReferencedR2Keys(content, [r2Key]).has(r2Key)
}

/**
 * Which of `r2Keys` are referenced by any content string, using the same
 * matching rules as {@link isR2KeyReferenced}. Cleanup checks every media
 * file against every document, so this builds one Aho-Corasick automaton over
 * all key patterns (`/<key>`, `"<key>"`, `'<key>'`; raw, URI-encoded, and
 * HTML-escaped-ampersand forms) and
 * scans each content string exactly once, instead of rescanning all content
 * per media file. Each string is scanned separately, so a reference split
 * across two documents never matches.
 */
export function findReferencedR2Keys(content: string[], r2Keys: Iterable<string>): Set<string> {
  const keys = [...new Set(r2Keys)].filter(Boolean)
  const referenced = new Set<string>()
  if (keys.length === 0 || content.length === 0) return referenced

  // Trie nodes: transitions, failure link, and pattern matches ending here
  // (including via failure links, merged in during construction). A match
  // from a `/<key>` pattern needs a boundary check on the following
  // character (see isR2KeyReferenced); a quoted pattern's closing quote is
  // already the boundary.
  interface Match { key: string; needsBoundary: boolean }
  const next: Array<Map<string, number>> = [new Map()]
  const fail: number[] = [0]
  const output: Match[][] = [[]]
  const addNode = (): number => {
    next.push(new Map())
    fail.push(0)
    output.push([])
    return next.length - 1
  }
  const addMatch = (node: number, match: Match) => {
    const existing = output[node]!.find(m => m.key === match.key)
    if (!existing) output[node]!.push(match)
    // A boundary-free match for the same key is strictly stronger.
    else if (existing.needsBoundary && !match.needsBoundary) existing.needsBoundary = false
  }

  for (const r2Key of keys) {
    // Raw, URI-encoded, and HTML-escaped-ampersand forms: stored markup may
    // carry '/files/uploads/a&amp;b.jpg' for the key 'uploads/a&b.jpg'.
    const variants = new Set([r2Key, encodeURI(r2Key)])
    for (const variant of [...variants]) variants.add(variant.replace(/&/g, '&amp;'))
    for (const variant of variants) {
      const patterns: Array<{ text: string; needsBoundary: boolean }> = [
        { text: `/${variant}`, needsBoundary: true },
        // A leading-slash key served from a root public base is referenced
        // as the key itself ('/uploads/hero.jpg'), which the '/<key>'
        // pattern above would only match in its '//uploads/…' form.
        ...(variant.startsWith('/') ? [{ text: variant, needsBoundary: true }] : []),
        { text: `"${variant}"`, needsBoundary: false },
        { text: `'${variant}'`, needsBoundary: false },
      ]
      for (const pattern of patterns) {
        let node = 0
        for (let i = 0; i < pattern.text.length; i++) {
          const ch = pattern.text[i]!
          let child = next[node]!.get(ch)
          if (child === undefined) {
            child = addNode()
            next[node]!.set(ch, child)
          }
          node = child
        }
        addMatch(node, { key: r2Key, needsBoundary: pattern.needsBoundary })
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
      for (const match of output[fail[child]!]!) addMatch(child, { ...match })
      queue.push(child)
    }
  }

  // Characters that would extend the matched key into a different, longer
  // key: another path segment, a longer filename, an encoded continuation.
  // Everything else (quote, whitespace, `?`, `#`, `)`, end of string, …)
  // terminates the reference. Deliberately conservative: a missed boundary
  // only keeps a file, a wrong one could delete a used file.
  const keyContinuation = /[\p{L}\p{N}/._~%+@-]/u

  for (const text of content) {
    let node = 0
    for (let i = 0; i < text.length; i++) {
      const ch = text[i]!
      while (node !== 0 && !next[node]!.has(ch)) node = fail[node]!
      node = next[node]!.get(ch) ?? 0
      for (const match of output[node]!) {
        if (referenced.has(match.key)) continue
        if (match.needsBoundary && i + 1 < text.length) {
          const following = String.fromCodePoint(text.codePointAt(i + 1)!)
          if (keyContinuation.test(following)) continue
        }
        referenced.add(match.key)
      }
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

/**
 * Original upload time of a media_asset document, epoch seconds. Stored in
 * the payload (`uploadedAt`) because a revision's created_at resets whenever
 * saveDraft replaces a published row (bulk move, metadata edit) — using it
 * would make an old asset look freshly uploaded after a move. Documents
 * created before the payload field existed fall back to created_at, and the
 * update paths backfill the field from it (or from the legacy row) on their
 * next write.
 */
export function mediaUploadedAt(doc: Document): number {
  const uploadedAt = (doc.data as Record<string, any>)?.uploadedAt
  return typeof uploadedAt === 'number' && uploadedAt > 0 ? uploadedAt : (doc.createdAt ?? 0)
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
    uploaded_at: mediaUploadedAt(doc),
    updated_at: doc.updatedAt,
  }
}

/** Map a media_asset document to the MediaFile view-model used by the media grid. */
export function mediaDocToFile(doc: Document, opts: MediaUrlOptions = {}) {
  const d = doc.data as Record<string, any>
  const mime = d.mimeType ?? ''
  const iso = new Date(mediaUploadedAt(doc) * 1000).toISOString()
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

/** One legacy row to resolve a canonical document for. */
export interface CanonicalLookup {
  legacyId: string
  r2Keys: string[]
  filename?: string
}

export interface CanonicalResolution {
  document: Document | null
  ambiguousFilename: boolean
  /** Every live document pointing at one of the lookup's r2Keys. */
  keyDocuments: Document[]
}

/**
 * Match one lookup against candidate documents already fetched for it (or
 * for a batch containing it). Priority: rootId, recorded legacyMediaId
 * association, candidate r2Keys in caller order, then a unique filename.
 */
function matchCanonical(docs: Document[], lookup: CanonicalLookup): CanonicalResolution {
  const keys = [...new Set(lookup.r2Keys.filter(Boolean))]
  const dataOf = (doc: Document) => doc.data as Record<string, any>
  const keyDocuments = docs.filter(doc => keys.includes(dataOf(doc).r2Key))
  const byFilename = lookup.filename
    ? docs.filter(
        doc =>
          dataOf(doc).filename === lookup.filename &&
          String(dataOf(doc).r2Key ?? '').split('/').pop() === lookup.filename,
      )
    : []
  const exact =
    docs.find(doc => doc.rootId === lookup.legacyId) ??
    docs.find(doc => dataOf(doc).legacyMediaId === lookup.legacyId) ??
    keys.map(key => docs.find(doc => dataOf(doc).r2Key === key)).find(Boolean)
  if (exact) return { document: exact, ambiguousFilename: false, keyDocuments }
  if (byFilename.length === 1) return { document: byFilename[0]!, ambiguousFilename: false, keyDocuments }
  return { document: null, ambiguousFilename: byFilename.length > 1, keyDocuments }
}

export class MediaDocumentService {
  constructor(private db: D1Database, private tenantId = 'default') {}

  /** Create a media_asset document from R2 upload metadata. Published-on-create (immediately usable). */
  async createFromUpload(meta: MediaUploadMeta, createdBy?: string): Promise<Document> {
    const svc = new DocumentsService(this.db, { queryableFields: MEDIA_QUERYABLE, tenantId: this.tenantId, maxVersionsPerRoot: 5 })
    // Immutable upload time (seconds): in the payload so later revisions keep
    // it, and as the document timestamps so a backfilled asset does not look
    // newly uploaded (or jump to the top of the updated_at-ordered list).
    const uploadedAt = meta.uploadedAt ?? Math.floor(Date.now() / 1000)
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
          uploadedAt,
          ...(meta.legacyMediaId ? { legacyMediaId: meta.legacyMediaId } : {}),
        },
        ownerId: createdBy ?? null,
        publishOnCreate: true,
        createdAt: uploadedAt,
        updatedAt: uploadedAt,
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

  /**
   * Resolve the canonical media_asset document for a legacy `media` row.
   * The legacy id is NOT reliably the canonical rootId: uploads dual-write
   * both with the same id, but the legacy backfill mirrors an existing row
   * into a document with a freshly generated rootId (idempotent by r2Key).
   * Match, in order, on rootId, on the legacyMediaId association recorded by
   * an earlier sync, on each candidate r2Key (callers pass the row's current
   * key and, for a move, the target key, so a document left pointing at
   * either side of a partially completed move is still found), and finally —
   * for documents left stale by a move that predates all of the above, whose
   * key is an unknown previous folder — on the stored filename, but only
   * when exactly one document carries it (upload filenames are generated, so
   * a unique filename identifies the asset; an ambiguous one must not be
   * guessed). Tenant-scoped. A null document with `ambiguousFilename`
   * false is a genuine legacy-only row; with it true, several documents
   * carry the filename and none matched exactly, so which (if any) is this
   * asset is unknown — destructive callers must fail closed rather than
   * delete around live documents. `keyDocuments` lists every live document
   * pointing at one of the candidate keys, so a caller about to write to a
   * target key can tell whether some other document already occupies it
   * even when the resolved document was matched some other way.
   */
  async resolveCanonicalForLegacy(
    legacyId: string,
    r2Keys: string[],
    filename?: string,
  ): Promise<CanonicalResolution> {
    const [resolution] = await this.resolveCanonicalForLegacyBatch([{ legacyId, r2Keys, filename }])
    return resolution!
  }

  /**
   * {@link resolveCanonicalForLegacy} for many legacy rows at once (cleanup
   * resolves every candidate). The json_extract predicates are unindexed,
   * so resolving row by row rescans the tenant's media documents per file;
   * this fetches the candidate documents for a chunk of rows in one query
   * and matches each row in memory with the same priority rules. Chunks
   * keep the bind count under D1's limit (worst case per row: legacy id,
   * association id, two keys, filename). Results align with `lookups`.
   */
  async resolveCanonicalForLegacyBatch(lookups: CanonicalLookup[]): Promise<CanonicalResolution[]> {
    const resolutions: CanonicalResolution[] = new Array(lookups.length)
    const CHUNK = 16
    for (let start = 0; start < lookups.length; start += CHUNK) {
      const chunk = lookups.slice(start, start + CHUNK)
      const legacyIds = [...new Set(chunk.map(l => l.legacyId).filter(Boolean))]
      const keys = [...new Set(chunk.flatMap(l => l.r2Keys).filter(Boolean))]
      const filenames = [...new Set(chunk.map(l => l.filename).filter((f): f is string => Boolean(f)))]
      const clauses: string[] = []
      const params: string[] = []
      const inClause = (expr: string, values: string[]) => {
        if (values.length === 0) return
        clauses.push(`${expr} IN (${values.map(() => '?').join(', ')})`)
        params.push(...values)
      }
      inClause('root_id', legacyIds)
      inClause("json_extract(data, '$.legacyMediaId')", legacyIds)
      inClause("json_extract(data, '$.r2Key')", keys)
      inClause("json_extract(data, '$.filename')", filenames)
      let docs: Document[] = []
      if (clauses.length > 0) {
        const { results } = await this.db
          .prepare(
            `SELECT * FROM documents WHERE tenant_id = ? AND type_id = 'media_asset' AND is_current_draft = 1 AND deleted_at IS NULL AND (${clauses.join(' OR ')}) ORDER BY created_at ASC, id ASC`,
          )
          .bind(this.tenantId, ...params)
          .all<Record<string, any>>()
        docs = (results ?? []).map(rowToMinimalDoc)
      }
      chunk.forEach((lookup, i) => {
        resolutions[start + i] = matchCanonical(docs, lookup)
      })
    }
    return resolutions
  }

  /** {@link resolveCanonicalForLegacy} for callers that only need the document. */
  async findCanonicalForLegacy(
    legacyId: string,
    r2Keys: string[],
    filename?: string,
  ): Promise<Document | null> {
    return (await this.resolveCanonicalForLegacy(legacyId, r2Keys, filename)).document
  }

  /**
   * Repair the canonical document that already mirrors a legacy row at
   * `r2Key`, for the backfill script: documents created by an earlier
   * backfill predate the payload `uploadedAt`/`legacyMediaId` fields, so
   * they report the backfill time as the upload time and can only be
   * re-resolved by key/filename. Stamp both from the legacy row. Returns
   * 'missing' when no document points at the key (the caller creates one),
   * 'current' when nothing needed changing, 'repaired' after an update,
   * and a 'skipped-*' status — leaving everything untouched — when several
   * documents share the key or the document at the key does not corroborate
   * this legacy row (explicit association with another row, or intrinsic
   * metadata that differs): claiming it would rebind another asset.
   * The patch is a direct json_set on the current row, not a new revision:
   * a saveDraft would reset created_at/updated_at and make the asset look
   * freshly uploaded in updated_at-ordered lists, which is the very
   * symptom being repaired. Neither field is queryable or FTS-indexed.
   */
  async repairLegacyMirror(row: {
    legacyId: string
    r2Key: string
    filename?: string | null
    originalName?: string | null
    mimeType?: string | null
    size?: number | null
    uploadedBy?: string | null
    /** Legacy uploaded_at, epoch seconds. */
    uploadedAt?: number | null
  }): Promise<'missing' | 'current' | 'repaired' | 'skipped-ambiguous' | 'skipped-foreign'> {
    const { results } = await this.db
      .prepare(
        "SELECT * FROM documents WHERE tenant_id = ? AND type_id = 'media_asset' AND is_current_draft = 1 AND json_extract(data, '$.r2Key') = ? ORDER BY created_at ASC, id ASC",
      )
      .bind(this.tenantId, row.r2Key)
      .all<Record<string, any>>()
    const docs = (results ?? []).map(rowToMinimalDoc)
    if (docs.length === 0) return 'missing'
    if (docs.length > 1) return 'skipped-ambiguous'
    const doc = docs[0]!
    const data = doc.data as Record<string, any>
    // A soft-deleted document at the key is not a live mirror to repair,
    // and creating a second document beside it would fork the asset.
    const deleted = (results![0] as Record<string, any>).deleted_at
    const corroborates =
      deleted == null &&
      (data.legacyMediaId == null || data.legacyMediaId === row.legacyId) &&
      (row.filename == null || data.filename == null || data.filename === row.filename) &&
      (row.originalName == null || data.originalName == null || data.originalName === row.originalName) &&
      (row.mimeType == null || data.mimeType == null || data.mimeType === row.mimeType) &&
      (row.size == null || data.size == null || data.size === row.size) &&
      (row.uploadedBy == null || doc.ownerId == null || doc.ownerId === row.uploadedBy)
    if (!corroborates) return 'skipped-foreign'

    const uploadedAt =
      typeof row.uploadedAt === 'number' && row.uploadedAt > 0 ? row.uploadedAt : undefined
    const sets: string[] = []
    const params: (string | number)[] = []
    if (data.legacyMediaId !== row.legacyId) {
      sets.push("data = json_set(data, '$.legacyMediaId', ?)")
      params.push(row.legacyId)
    }
    if (uploadedAt !== undefined && data.uploadedAt !== uploadedAt) {
      sets.push("data = json_set(data, '$.uploadedAt', ?)")
      params.push(uploadedAt)
    }
    if (sets.length === 0) return 'current'
    // Each json_set reads the row's data; chaining them in one UPDATE would
    // have the second assignment overwrite the first in SQLite, so apply
    // them one statement at a time.
    for (let i = 0; i < sets.length; i++) {
      await this.db
        .prepare(`UPDATE documents SET ${sets[i]} WHERE id = ? AND tenant_id = ?`)
        .bind(params[i]!, doc.id, this.tenantId)
        .run()
    }
    return 'repaired'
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

  /**
   * Payload patch with the immutable upload time carried over. saveDraft on
   * a published asset creates a replacement row with created_at = now, so an
   * asset whose payload predates the uploadedAt field would otherwise start
   * reporting the revision time as its upload time after any edit/move.
   * `seedUploadedAt` (the legacy row's uploaded_at, when the caller has it)
   * wins over the current revision's created_at, which for a backfilled
   * asset is only the backfill time.
   */
  private async withPreservedUploadedAt(
    rootId: string,
    patch: Record<string, any>,
    seedUploadedAt?: number,
  ): Promise<Record<string, any>> {
    const current = await this.getByRootId(rootId)
    if (!current) return patch // saveDraft below throws the not-found error
    const existing = (current.data as Record<string, any>).uploadedAt
    if (typeof existing === 'number' && existing > 0) return patch
    return { ...patch, uploadedAt: seedUploadedAt ?? current.createdAt }
  }

  /** Update alt/caption/tags on a media_asset document (saveDraft + publish atomically). */
  async updateMetadata(
    rootId: string,
    meta: { alt?: string | null; caption?: string | null; tags?: string[] },
    updatedBy?: string,
  ): Promise<Document> {
    const svc = new DocumentsService(this.db, { queryableFields: MEDIA_QUERYABLE, tenantId: this.tenantId, maxVersionsPerRoot: 5 })
    const data = await this.withPreservedUploadedAt(rootId, { ...meta })
    const newDraft = await svc.saveDraft(rootId, { data }, updatedBy)
    return svc.publish(newDraft.id, updatedBy)
  }

  /** Update folder/r2Key on a media_asset document after a bulk move (saveDraft + publish). */
  async updateLocation(
    rootId: string,
    loc: { folder: string; r2Key: string; uploadedAt?: number; legacyId?: string },
    updatedBy?: string,
  ): Promise<Document> {
    const svc = new DocumentsService(this.db, { queryableFields: MEDIA_QUERYABLE, tenantId: this.tenantId, maxVersionsPerRoot: 5 })
    const { uploadedAt: seedUploadedAt, legacyId, ...location } = loc
    // Record the legacy-row association so a later partial move can always
    // re-resolve this document, even if its key no longer matches either
    // side of the move (see findCanonicalForLegacy).
    const patch = legacyId ? { ...location, legacyMediaId: legacyId } : { ...location }
    const data = await this.withPreservedUploadedAt(rootId, patch, seedUploadedAt)
    const newDraft = await svc.saveDraft(rootId, { data }, updatedBy)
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

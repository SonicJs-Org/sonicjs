import { D1Database } from '@cloudflare/workers-types'
import type { Document, DocumentRow, PrincipalRef, Permission, DocumentTypeSettings } from '../schemas/document'
import { DocumentPermissionsService } from './document-permissions'

function rowToDocument(row: DocumentRow): Document {
  return {
    id: row.id,
    rootId: row.root_id,
    typeId: row.type_id,
    typeVersion: row.type_version,
    versionOfId: row.version_of_id,
    versionNumber: row.version_number,
    isCurrentDraft: row.is_current_draft === 1,
    isPublished: row.is_published === 1,
    status: row.status,
    parentRootId: row.parent_root_id,
    slug: row.slug,
    path: row.path,
    title: row.title,
    zone: row.zone,
    sortOrder: row.sort_order,
    visible: row.visible === 1,
    publishedAt: row.published_at,
    scheduledAt: row.scheduled_at,
    expiresAt: row.expires_at,
    deletedAt: row.deleted_at,
    tenantId: row.tenant_id,
    locale: row.locale,
    translationGroupId: row.translation_group_id,
    data: JSON.parse(row.data),
    metadata: JSON.parse(row.metadata),
    ownerId: row.owner_id,
    createdBy: row.created_by,
    updatedBy: row.updated_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  }
}

export type ListStatus = 'published' | 'draft' | 'all'

export interface ListDocumentsOptions {
  typeId?: string
  /** Which lifecycle axis to list: published row, current-draft row, or either. */
  status?: ListStatus
  locale?: string
  parentRootId?: string
  limit?: number
  cursorUpdatedAt?: number
  cursorId?: string
  now?: number
  /** Resolved generated-column filters, e.g. { column: 'q_tst_rating', value: 4 }. Caller maps
   *  field→column via the type's queryableFields; column names are format-guarded here too. */
  scalarFilters?: Array<{ column: string; value: string | number }>
  /** Multi-valued facet filter, e.g. { field: 'tags', value: 'homepage' }. Bound as params. */
  facetFilter?: { field: string; value: string }
  /** Generated-column to sort by (else keyset on updated_at). Format-guarded. */
  sortColumn?: string | null
  sortDir?: 'ASC' | 'DESC'
  /** Apply the schedule window (scheduled_at/expires_at) — public reads only. */
  timeWindow?: boolean
}

/** Options for the admin "All" content index (current drafts across many types, page-numbered). */
export interface AdminIndexOptions {
  /** Restrict to these document types (empty / omitted = no type restriction). */
  typeIds?: string[]
  /** 'deleted' lists soft-deleted roots; 'published'/'draft' refine by the published flag. */
  status?: 'all' | 'published' | 'draft' | 'deleted'
  /** Substring match on title or data.author. */
  search?: string
}

/** Lightweight row for the admin "All" content index — no `data` blob. updated_at is in SECONDS. */
export interface AdminIndexRow {
  root_id: string
  title: string | null
  slug: string | null
  is_published: number
  updated_at: number
  type_display_name: string
  author_label: string
}

// Generated-column / sort identifiers are interpolated into SQL (column names cannot be bound), so
// every interpolated identifier must match this before it reaches a query. Callers resolve them from
// trusted queryableFields config; this is defense-in-depth against a raw user string slipping through.
const SAFE_IDENTIFIER = /^[a-z_][a-z0-9_]*$/

// Single tenant-scoped data-access chokepoint. All reads and writes go through here.
// tenant_id is injected from constructor context; route handlers never build raw SQL.
export class DocumentRepository {
  private permissions: DocumentPermissionsService

  constructor(
    private db: D1Database,
    private tenantId: string,
  ) {
    this.permissions = new DocumentPermissionsService(db)
  }

  // ─── Reads ───────────────────────────────────────────────────────────────

  async getById(id: string): Promise<Document | null> {
    const row = await this.db
      .prepare('SELECT * FROM documents WHERE id = ? AND tenant_id = ?')
      .bind(id, this.tenantId)
      .first<DocumentRow>()
    return row ? rowToDocument(row) : null
  }

  async getCurrentDraft(rootId: string): Promise<Document | null> {
    const row = await this.db
      .prepare('SELECT * FROM documents WHERE root_id = ? AND tenant_id = ? AND is_current_draft = 1')
      .bind(rootId, this.tenantId)
      .first<DocumentRow>()
    return row ? rowToDocument(row) : null
  }

  async getPublished(rootId: string): Promise<Document | null> {
    const row = await this.db
      .prepare('SELECT * FROM documents WHERE root_id = ? AND tenant_id = ? AND is_published = 1')
      .bind(rootId, this.tenantId)
      .first<DocumentRow>()
    return row ? rowToDocument(row) : null
  }

  /**
   * The live head of a root: its current draft when one exists, otherwise the
   * highest undeleted version. Soft-deleted roots resolve to null. Delete
   * handlers use this to identify the root and snapshot its data for the
   * lifecycle hooks without building raw document SQL (R4).
   */
  async getRootHead(rootId: string): Promise<Document | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM documents
         WHERE root_id = ? AND tenant_id = ? AND deleted_at IS NULL
         ORDER BY is_current_draft DESC, version_number DESC LIMIT 1`,
      )
      .bind(rootId, this.tenantId)
      .first<DocumentRow>()
    return row ? rowToDocument(row) : null
  }

  // Slug lookup for a single doc. Prefer the published row; fall back to the current
  // draft so a never-published doc is still reachable by slug (matches getById, which
  // resolves drafts too). ORDER BY makes the preference deterministic when both exist.
  async getBySlug(typeId: string, slug: string): Promise<Document | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM documents
         WHERE tenant_id = ? AND type_id = ? AND slug = ? AND deleted_at IS NULL
           AND (is_published = 1 OR is_current_draft = 1)
         ORDER BY is_published DESC LIMIT 1`,
      )
      .bind(this.tenantId, typeId, slug)
      .first<DocumentRow>()
    return row ? rowToDocument(row) : null
  }

  // Unified, tenant-scoped list with optional generated-column / facet filters and sort. This is the
  // single place document list SQL is built — route handlers must call this, never inline SQL (R4).
  async list(opts: ListDocumentsOptions = {}): Promise<Document[]> {
    const limit = Math.min(opts.limit ?? 50, 200)
    const status: ListStatus = opts.status ?? 'published'
    const useFacetJoin = !!opts.facetFilter
    const p = useFacetJoin ? 'd.' : '' // column prefix when joining facets

    const params: (string | number)[] = [this.tenantId]
    let sql = useFacetJoin
      ? 'SELECT d.* FROM documents d JOIN document_facets f ON f.document_id = d.id WHERE d.tenant_id = ?'
      : 'SELECT * FROM documents WHERE tenant_id = ?'

    sql += ` AND ${p}deleted_at IS NULL`

    if (opts.typeId) { sql += ` AND ${p}type_id = ?`; params.push(opts.typeId) }

    if (status === 'published') sql += ` AND ${p}is_published = 1`
    else if (status === 'draft') sql += ` AND ${p}is_current_draft = 1`
    else sql += ` AND (${p}is_published = 1 OR ${p}is_current_draft = 1)`

    if (opts.facetFilter) {
      sql += ' AND f.field_name = ? AND f.value_text = ?'
      params.push(opts.facetFilter.field, opts.facetFilter.value)
    }

    if (opts.timeWindow) {
      const now = opts.now ?? Math.floor(Date.now() / 1000)
      sql += ` AND (${p}scheduled_at IS NULL OR ${p}scheduled_at <= ?) AND (${p}expires_at IS NULL OR ${p}expires_at > ?)`
      params.push(now, now)
    }

    if (opts.locale && opts.locale !== 'default') { sql += ` AND ${p}locale = ?`; params.push(opts.locale) }
    if (opts.parentRootId !== undefined) { sql += ` AND ${p}parent_root_id = ?`; params.push(opts.parentRootId) }

    for (const sf of opts.scalarFilters ?? []) {
      if (!SAFE_IDENTIFIER.test(sf.column)) throw new Error(`Unsafe filter column: ${sf.column}`)
      sql += ` AND ${p}${sf.column} = ?`
      params.push(sf.value)
    }

    if (opts.cursorUpdatedAt !== undefined && opts.cursorId) {
      sql += ` AND (${p}updated_at < ? OR (${p}updated_at = ? AND ${p}id < ?))`
      params.push(opts.cursorUpdatedAt, opts.cursorUpdatedAt, opts.cursorId)
    }

    const dir = opts.sortDir === 'ASC' ? 'ASC' : 'DESC'
    if (opts.sortColumn) {
      if (!SAFE_IDENTIFIER.test(opts.sortColumn)) throw new Error(`Unsafe sort column: ${opts.sortColumn}`)
      sql += ` ORDER BY ${p}${opts.sortColumn} ${dir}, ${p}id ${dir} LIMIT ?`
    } else {
      sql += ` ORDER BY ${p}updated_at ${dir}, ${p}id ${dir} LIMIT ?`
    }
    params.push(limit)

    const result = await this.db.prepare(sql).bind(...params).all<DocumentRow>()
    return (result.results ?? []).map(rowToDocument)
  }

  // ─── Admin "All" content index ────────────────────────────────────────────
  // Page-numbered list of current drafts across many types for /admin/content?model=all. Built so the
  // default view is served by idx_docs_tenant_draft_updated (migration 0008) without a temp sort —
  // on telemetry-heavy installs the old inline query read ~785k rows per request and tripped D1's
  // per-10s resource limit.

  private adminIndexWhere(opts: AdminIndexOptions, forOrderedList: boolean): { where: string; params: (string | number)[] } {
    const conds = ['d.is_current_draft = 1', 'd.tenant_id = ?']
    const params: (string | number)[] = [this.tenantId]
    const typeIds = opts.typeIds ?? []
    if (typeIds.length > 0) {
      // For the ordered list, unary `+` keeps the multi-value IN from steering the planner onto
      // idx_documents_drafts (tenant, type) and temp-sorting every match by updated_at. The count
      // has no ORDER BY, so it keeps the plain (indexable) predicate.
      conds.push(`${forOrderedList ? '+' : ''}d.type_id IN (${typeIds.map(() => '?').join(',')})`)
      params.push(...typeIds)
    }
    if (opts.status === 'deleted') conds.push('d.deleted_at IS NOT NULL')
    else {
      conds.push('d.deleted_at IS NULL')
      if (opts.status === 'published') conds.push('d.is_published = 1')
      else if (opts.status === 'draft') conds.push('d.is_published = 0')
    }
    if (opts.search) {
      conds.push("(d.title LIKE ? OR json_extract(d.data,'$.author') LIKE ?)")
      const like = `%${opts.search}%`
      params.push(like, like)
    }
    return { where: conds.join(' AND '), params }
  }

  async listAdminIndex(opts: AdminIndexOptions & { limit: number; offset: number }): Promise<AdminIndexRow[]> {
    const { where, params } = this.adminIndexWhere(opts, true)
    const result = await this.db.prepare(
      `SELECT d.root_id, d.title, d.slug, d.is_published, d.updated_at,
              dt.display_name AS type_display_name,
              COALESCE(u.email, d.created_by, 'System') AS author_label
       FROM documents d
       JOIN document_types dt ON dt.id = d.type_id
       LEFT JOIN auth_user u ON u.id = d.created_by
       WHERE ${where}
       ORDER BY d.updated_at DESC
       LIMIT ? OFFSET ?`,
    ).bind(...params, opts.limit, opts.offset).all<AdminIndexRow>()
    return result.results ?? []
  }

  /**
   * Count matches, reading at most `cap + 1` of them. Returns `{ count, capped }` where `capped`
   * means there are MORE than `cap` matches and `count === cap` is only a lower bound. An exact
   * COUNT(*) here scans every document on each page load.
   */
  async countAdminIndex(opts: AdminIndexOptions, cap: number): Promise<{ count: number; capped: boolean }> {
    const { where, params } = this.adminIndexWhere(opts, false)
    const row = await this.db.prepare(
      `SELECT COUNT(*) AS count FROM (SELECT 1 FROM documents d WHERE ${where} LIMIT ?)`,
    ).bind(...params, cap + 1).first<{ count: number }>()
    const raw = Number(row?.count ?? 0)
    return raw > cap ? { count: cap, capped: true } : { count: raw, capped: false }
  }

  listPublished(opts: ListDocumentsOptions = {}): Promise<Document[]> {
    return this.list({ ...opts, status: 'published', timeWindow: true })
  }

  listDrafts(opts: ListDocumentsOptions = {}): Promise<Document[]> {
    return this.list({ ...opts, status: 'draft' })
  }

  async getVersionHistory(rootId: string): Promise<Document[]> {
    const result = await this.db
      .prepare('SELECT * FROM documents WHERE root_id = ? AND tenant_id = ? ORDER BY version_number DESC')
      .bind(rootId, this.tenantId)
      .all<DocumentRow>()
    return (result.results ?? []).map(rowToDocument)
  }

  // ─── "Where Used" lookup ──────────────────────────────────────────────────

  async getInboundReferences(toRootId: string): Promise<Array<{ fromDocumentId: string; fieldName: string; refStrength: string }>> {
    const result = await this.db
      .prepare(
        `SELECT r.from_document_id, r.field_name, r.ref_strength
         FROM document_references r
         JOIN documents d ON d.id = r.from_document_id
         WHERE r.tenant_id = ? AND r.to_root_id = ?
           AND (d.is_published = 1 OR d.is_current_draft = 1)
           AND d.deleted_at IS NULL`,
      )
      .bind(this.tenantId, toRootId)
      .all<{ from_document_id: string; field_name: string; ref_strength: string }>()

    return (result.results ?? []).map(r => ({
      fromDocumentId: r.from_document_id,
      fieldName: r.field_name,
      refStrength: r.ref_strength,
    }))
  }

  // ─── ACL ──────────────────────────────────────────────────────────────────

  async isAllowed(
    principalSet: PrincipalRef[],
    rootId: string,
    permission: Permission,
    typeSettings: DocumentTypeSettings,
  ): Promise<boolean> {
    return this.permissions.isAllowed(principalSet, rootId, permission, typeSettings, this.tenantId)
  }
}

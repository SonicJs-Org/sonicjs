import type { D1Database } from '@cloudflare/workers-types'
import type { DocumentPermissionRow, DocumentType, PrincipalRef } from '../schemas/document'
import { DocumentPermissionsService } from './document-permissions'
import { RbacService } from './rbac'
import { getCollectionRegistry } from './collection-registry'

// The role principal is one projected label; RBAC assignments are global, so only the default tenant uses them.
export async function heldRoleIds(db: D1Database, principalSet: PrincipalRef[], tenantId: string): Promise<string[]> {
  const user = principalSet.find((p) => p.type === 'user')
  if (!user || tenantId !== 'default') return []
  return (await new RbacService(db).getRolesForUser(user.id)).map((r) => r.id)
}

function withRoles(principalSet: PrincipalRef[], ids: string[]): PrincipalRef[] {
  const have = new Set(principalSet.filter((p) => p.type === 'role').map((p) => p.id))
  return [...principalSet, ...ids.filter((id) => !have.has(id)).map((id) => ({ type: 'role' as const, id }))]
}

// For rows of a type the caller may read: a per-document deny on the caller or any held role hides the row,
// whether the type was opened by base grants or by a role grant.
export function createRowDenyCheck(db: D1Database, principalSet: PrincipalRef[], held: string[], tenantId: string) {
  const perms = new DocumentPermissionsService(db)
  const ps = withRoles(principalSet, held)
  return async (rootId: string): Promise<boolean> =>
    !(await perms.getDocumentPermissions(rootId, ps, 'read', tenantId)).some((o) => o.effect === 'deny')
}

// The seeded roles grant `document_type:*`, so a role grant opens active collections only, never internal,
// pii or auth types.
export function roleGrantsApply(typeId: string, docType: { settings?: any; isActive?: boolean; isAuth?: boolean } | null | undefined): boolean {
  const collection = getCollectionRegistry().getByName(typeId)
  const s = docType?.settings ?? {}
  return !!collection && collection.isActive !== false && !collection.internal &&
    docType?.isActive !== false && !s.internal && !s.pii && !docType?.isAuth
}

// SQL form of the per-row check for a type the caller may read (`canReadType`): the live row is visible
// unless a read deny names the caller or a held role. Allow overrides can't change that. `d` is `documents`.
export function visibleRowSql(principals: PrincipalRef[], tenantId: string, now: number): { where: string; binds: unknown[] } {
  const named = principals.map(() => '(p.principal_type = ? AND p.principal_id = ?)').join(' OR ') || '0'
  return {
    where: `d.tenant_id = ? AND d.deleted_at IS NULL AND d.is_published = 1
      AND (d.scheduled_at IS NULL OR d.scheduled_at <= ?) AND (d.expires_at IS NULL OR d.expires_at > ?)
      AND NOT EXISTS (SELECT 1 FROM document_permissions p WHERE p.tenant_id = d.tenant_id AND p.root_id = d.root_id
        AND p.permission = 'read' AND p.effect = 'deny' AND (${named}))`,
    binds: [tenantId, now, now, ...principals.flatMap((p) => [p.type, p.id])],
  }
}

// Document ACL first, then a `document_type:<type>` read grant on any role the caller holds (default tenant
// only: RBAC roles are global). Role grants open live rows of the types `roleGrantsApply` allows.
export function createDocumentReadAccess(db: D1Database, principalSet: PrincipalRef[], requestTenant: string) {
  const perms = new DocumentPermissionsService(db)
  const rbac = new RbacService(db)
  let principals: Promise<PrincipalRef[]> | undefined
  let grants: ReturnType<RbacService['heldGrants']> | undefined

  // Every held role joins the principal set, so a deny keyed to any of them applies.
  const allPrincipals = () => (principals ??= heldRoleIds(db, principalSet, requestTenant).then((ids) => withRoles(principalSet, ids)))

  // Roles are read once per request, however many types are checked.
  const rbacGrants = async (typeId: string): Promise<boolean> => {
    grants ??= allPrincipals().then((ps) => rbac.heldGrants(ps.filter((p) => p.type === 'role').map((p) => p.id)))
    return rbac.grantsAllow(await grants, `document_type:${typeId}`, 'read')
  }

  const decide = async (ps: PrincipalRef[], overrides: DocumentPermissionRow[], docType: DocumentType, live: boolean) => {
    if (perms.isAllowedSync(ps, overrides, 'read', docType.settings)) return true
    if (!live || requestTenant !== 'default' || overrides.some((o) => o.effect === 'deny')) return false
    return roleGrantsApply(docType.id, docType) && rbacGrants(docType.id)
  }

  return {
    /** The caller's principals plus every role they hold. */
    principals: allPrincipals,

    /** Whether the caller may read live rows of the type at all, before any per-document override. */
    async canReadType(docType: DocumentType): Promise<boolean> {
      return decide(await allPrincipals(), [], docType, true)
    },

    /**
     * `docTenant` is where the row lives (the global pool for `settings.global` types). `live`: the row is
     * published, not deleted, and inside its schedule window; role grants open nothing else.
     */
    async canRead(rootId: string, docType: DocumentType, docTenant: string, live: boolean): Promise<boolean> {
      const ps = await allPrincipals()
      return decide(ps, await perms.getDocumentPermissions(rootId, ps, 'read', docTenant), docType, live)
    },

  }
}

// Tenant invite emails must link to this site, never to the request's Origin header.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { Hono } from 'hono'
import { createTestD1, type TestD1 } from '../../../../__tests__/utils/d1-sqlite'
import { setEmailService, resetEmailService } from '../../../../services/email/email-service-singleton'
import { PluginService } from '../../../../services/plugin-service'
import { TenantService } from '../services/tenant-service'
import { createTenantAdminRoutes } from '../routes/admin'

vi.mock('../../../../middleware/auth', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../middleware/auth')>()),
  requireAuth: () => async (_c: unknown, next: () => Promise<void>) => next(),
}))

const SITE = 'https://sonic.test'
const TENANT = 'https://acme.example.org'
const EVIL = 'https://evil.example'

let db: TestD1
let sent: Array<{ text: string }>

function makeApp() {
  const app = new Hono()
  app.use('*', async (c, next) => {
    c.env = { DB: db, BETTER_AUTH_URL: SITE } as never
    c.set('user' as never, { userId: 'admin-1', email: 'admin@site.test', role: 'admin' } as never)
    await next()
  })
  app.route('/admin/tenants', createTenantAdminRoutes())
  return app
}

beforeEach(async () => {
  db = createTestD1()
  sent = []
  setEmailService({
    getProviderName: () => 'test',
    send: vi.fn(async (msg: { text: string }) => {
      sent.push(msg)
      return { ok: true }
    }),
  } as never)
  vi.spyOn(PluginService.prototype, 'getPlugin').mockResolvedValue({ status: 'active' } as never)
  await new TenantService(db as never).createTenant({ name: 'Acme', slug: 'acme' })
})

afterEach(() => {
  resetEmailService()
  db.close()
  vi.restoreAllMocks()
})

describe('tenant invitation link origin', () => {
  it('invite and resend emails use BETTER_AUTH_URL, not the request URL or the Origin header', async () => {
    const app = makeApp()
    const headers = { 'Content-Type': 'application/x-www-form-urlencoded', Origin: EVIL }
    const invited = await app.request(`${TENANT}/admin/tenants/acme/invitations`, {
      method: 'POST',
      headers,
      body: new URLSearchParams({ email: 'new@acme.test', role: 'viewer' }),
    })
    expect(invited.status).toBe(302)
    const { id } = db.raw.prepare('SELECT id FROM auth_tenant_invitation').get() as { id: string }
    const resent = await app.request(`${TENANT}/admin/tenants/acme/invitations/${id}/resend`, { method: 'POST', headers })
    expect(resent.status).toBe(302)
    expect(sent).toHaveLength(2)
    for (const { text } of sent) {
      expect(text).toContain(`${SITE}/join/invite?token=`)
      expect(text).not.toContain('evil.example')
    }
  })
})

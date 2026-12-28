// @ts-nocheck
// Resilience of the first-boot bootstrap (follow-up to the FK-race fix, issue #1017).
//
// Real better-sqlite3 D1 + the real bootstrapMiddleware. Each block pins one failure mode:
//   - a run that never settles must not hang every later request (single-flight + timeout);
//   - a failure that persists must not re-run the full bootstrap on every request (backoff),
//     nor send a telemetry snapshot each time;
//   - a KV marker must not short-circuit a database that lacks the system seed (CI previews
//     share one KV namespace, and the marker is keyed by version, not by database);
//   - a core plugin that fails to install must keep the marker unwritten.
import { Hono } from 'hono'
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { createTestD1 } from '../utils/d1-sqlite'
import { bootstrapMiddleware, resetBootstrap, _setBootstrapTimingForTests } from '../../middleware/bootstrap'
import { MigrationService } from '../../services/migrations'
import { RbacService } from '../../services/rbac'
import { PluginService } from '../../services/plugin-service'
import { bootstrapDocumentTypes } from '../../services/document-types-seed'
import { getTelemetryService } from '../../services/telemetry-service'
import { SONICJS_VERSION } from '../../utils/version'

// app.request('/') creates a Request without a host header, so host = '' and no suffix
const MARKER = `_sonicjs_bootstrap_v${SONICJS_VERSION}`

function makeKv(initial: Record<string, string> = {}) {
  const store = new Map(Object.entries(initial))
  return {
    store,
    get: vi.fn(async (k) => store.get(k) ?? null),
    put: vi.fn(async (k, v) => void store.set(k, v)),
    delete: vi.fn(async (k) => void store.delete(k)),
  }
}

function makeApp(config = { plugins: { disableAll: true } }) {
  const app = new Hono()
  app.use('*', bootstrapMiddleware(config, []))
  app.get('/', (c) => c.text('ok'))
  return app
}

const count = (db, sql) => db.raw.prepare(sql).get().n
const adminRoles = (db) =>
  count(db, "SELECT COUNT(*) AS n FROM documents WHERE type_id = 'rbac_role' AND slug = 'role-admin'")

let db
let snapshot
beforeEach(() => {
  db = createTestD1()
  resetBootstrap()
  vi.spyOn(console, 'log').mockImplementation(() => {})
  vi.spyOn(console, 'warn').mockImplementation(() => {})
  vi.spyOn(console, 'error').mockImplementation(() => {})
  vi.stubGlobal('fetch', vi.fn(async () => new Response('{}')))
  snapshot = vi.spyOn(getTelemetryService(), 'trackProjectSnapshot').mockResolvedValue(undefined)
})
afterEach(() => {
  resetBootstrap()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  db.close()
})

// Note: the original PR's "never settles" tests require a waitUntil-based architecture
// where bootstrap runs in the background. Main's bootstrap runs inline in the request
// handler. Main's single-flight resilience is tested in bootstrap-single-flight.test.ts.

describe('a bootstrap that keeps failing', () => {
  it('is retried after the backoff window, not on every request', async () => {
    const schema = vi.spyOn(MigrationService.prototype, 'ensureSchemaCompatibility')
    vi.spyOn(RbacService.prototype, 'ensureSystemRbacSeed').mockRejectedValue(new Error('seed broken'))
    const kv = makeKv()
    const app = makeApp()

    for (let i = 0; i < 5; i++) {
      const res = await app.request('/', {}, { DB: db, CACHE_KV: kv })
      expect(res.status).toBe(200)
    }
    expect(schema).toHaveBeenCalledTimes(1)
    expect(kv.store.has(MARKER)).toBe(false)

    _setBootstrapTimingForTests({ retryBackoffMs: 0 }) // window elapsed
    await app.request('/', {}, { DB: db, CACHE_KV: kv })
    expect(schema).toHaveBeenCalledTimes(2)
  })

  it('sends no telemetry snapshot for a failed run, and one for a successful run', async () => {
    const seed = vi.spyOn(RbacService.prototype, 'ensureSystemRbacSeed').mockRejectedValueOnce(new Error('seed broken'))
    const app = makeApp()

    await app.request('/', {}, { DB: db })
    expect(snapshot).not.toHaveBeenCalled()

    _setBootstrapTimingForTests({ retryBackoffMs: 0 })
    seed.mockRestore()
    await app.request('/', {}, { DB: db })
    expect(snapshot).toHaveBeenCalledTimes(1)
  })
})

describe('the KV fast path', () => {
  it('ignores a marker over a database without the system seed, and seeds it', async () => {
    // What another CI preview sharing this KV leaves behind: a marker for this version,
    // over a DB whose types exist but whose RBAC seed never landed.
    await bootstrapDocumentTypes(db)
    expect(adminRoles(db)).toBe(0)
    const kv = makeKv({ [MARKER]: '1' })

    const res = await makeApp().request('/', {}, { DB: db, CACHE_KV: kv })
    expect(res.status).toBe(200)
    expect(adminRoles(db)).toBe(1)
  })

  it('repairs a missing FTS key map before honoring a cached bootstrap marker', async () => {
    const kv = makeKv()
    await makeApp().request('/', {}, { DB: db, CACHE_KV: kv })
    expect(kv.store.get(MARKER)).toBe('1')

    const preservedId = db.raw
      .prepare("SELECT id FROM documents WHERE type_id = 'rbac_role' AND slug = 'role-admin' AND is_current_draft = 1")
      .get().id
    db.raw
      .prepare(
        `INSERT INTO documents_fts
           (title, slug, body, document_id, type_id, status, created_at, updated_at, tenant_id, is_published)
         VALUES ('Preserved', 'preserved', 'rollout content', ?, 'rbac_role', 'draft', 1, 1, 'default', 0)`,
      )
      .run(preservedId)
    db.raw.prepare('DROP TABLE documents_fts_keys').run()

    resetBootstrap() // a new isolate carrying the valid-looking cached marker
    const schema = vi.spyOn(MigrationService.prototype, 'ensureSchemaCompatibility')
    const res = await makeApp().request('/', {}, { DB: db, CACHE_KV: kv })
    expect(res.status).toBe(200)
    expect(schema).toHaveBeenCalledTimes(1)
    const backfilled = db.raw
      .prepare('SELECT fts_rowid, document_id FROM documents_fts_keys WHERE document_id = ?')
      .get(preservedId)
    const ftsRow = db.raw
      .prepare('SELECT rowid FROM documents_fts WHERE document_id = ?')
      .get(preservedId)
    expect(backfilled).toEqual({ fts_rowid: ftsRow.rowid, document_id: preservedId })
    expect(db.raw.prepare('SELECT COUNT(*) AS n FROM documents_fts WHERE document_id = ?').get(preservedId).n).toBe(1)
  })

  it('runs deferred FTS reconciliation once when the post-deploy window is due', async () => {
    const kv = makeKv()
    await makeApp().request('/', {}, { DB: db, CACHE_KV: kv })
    await vi.waitFor(() =>
      expect(
        db.raw
          .prepare('SELECT status, due_at FROM documents_fts_reconcile_state WHERE version = ?')
          .get(SONICJS_VERSION),
      ).toMatchObject({ status: 'due' }),
    )
    db.raw
      .prepare('UPDATE documents_fts_reconcile_state SET due_at = ? WHERE version = ?')
      .run(Date.now() - 1, SONICJS_VERSION)

    resetBootstrap()
    const reconcile = vi.spyOn(MigrationService.prototype, 'reconcileFtsKeys').mockResolvedValue(undefined)
    const res = await makeApp().request('/', {}, { DB: db, CACHE_KV: kv })
    expect(res.status).toBe(200)
    await vi.waitFor(() => expect(reconcile).toHaveBeenCalledTimes(1))
    await vi.waitFor(() =>
      expect(
        db.raw
          .prepare('SELECT status FROM documents_fts_reconcile_state WHERE version = ?')
          .get(SONICJS_VERSION),
      ).toEqual({ status: 'done' }),
    )

    resetBootstrap()
    await makeApp().request('/', {}, { DB: db, CACHE_KV: kv })
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(reconcile).toHaveBeenCalledTimes(1)
  })

  it('warm isolates dispatch due FTS reconciliation without resetBootstrap()', async () => {
    _setBootstrapTimingForTests({ ftsReconcileCheckMs: 0 })
    const kv = makeKv()
    const app = makeApp()
    await app.request('/', {}, { DB: db, CACHE_KV: kv })
    await vi.waitFor(() =>
      expect(
        db.raw
          .prepare('SELECT status FROM documents_fts_reconcile_state WHERE version = ?')
          .get(SONICJS_VERSION),
      ).toEqual({ status: 'due' }),
    )
    db.raw
      .prepare('UPDATE documents_fts_reconcile_state SET due_at = ? WHERE version = ?')
      .run(Date.now() - 1, SONICJS_VERSION)

    const reconcile = vi.spyOn(MigrationService.prototype, 'reconcileFtsKeys').mockResolvedValue(undefined)
    // Same isolate: bootstrapComplete stays true and the request takes the warm short-circuit.
    const res = await app.request('/', {}, { DB: db, CACHE_KV: kv })
    expect(res.status).toBe(200)
    await vi.waitFor(() => expect(reconcile).toHaveBeenCalledTimes(1))
    await vi.waitFor(() =>
      expect(
        db.raw
          .prepare('SELECT status FROM documents_fts_reconcile_state WHERE version = ?')
          .get(SONICJS_VERSION),
      ).toEqual({ status: 'done' }),
    )
  })

  it('runs deferred FTS reconciliation without CACHE_KV', async () => {
    _setBootstrapTimingForTests({ ftsReconcileCheckMs: 0 })
    await makeApp().request('/', {}, { DB: db })
    await vi.waitFor(() =>
      expect(
        db.raw
          .prepare('SELECT status FROM documents_fts_reconcile_state WHERE version = ?')
          .get(SONICJS_VERSION),
      ).toEqual({ status: 'due' }),
    )
    db.raw
      .prepare('UPDATE documents_fts_reconcile_state SET due_at = ? WHERE version = ?')
      .run(Date.now() - 1, SONICJS_VERSION)

    resetBootstrap()
    const reconcile = vi.spyOn(MigrationService.prototype, 'reconcileFtsKeys').mockResolvedValue(undefined)
    const res = await makeApp().request('/', {}, { DB: db })
    expect(res.status).toBe(200)
    await vi.waitFor(() => expect(reconcile).toHaveBeenCalledTimes(1))
    await vi.waitFor(() =>
      expect(
        db.raw
          .prepare('SELECT status FROM documents_fts_reconcile_state WHERE version = ?')
          .get(SONICJS_VERSION),
      ).toEqual({ status: 'done' }),
    )
  })

  it('retries a failed FTS reconciliation after the durable retry window', async () => {
    _setBootstrapTimingForTests({ ftsReconcileCheckMs: 0, retryBackoffMs: 0 })
    const kv = makeKv()
    const app = makeApp()
    await app.request('/', {}, { DB: db, CACHE_KV: kv })
    await vi.waitFor(() =>
      expect(
        db.raw
          .prepare('SELECT status FROM documents_fts_reconcile_state WHERE version = ?')
          .get(SONICJS_VERSION),
      ).toEqual({ status: 'due' }),
    )
    db.raw
      .prepare('UPDATE documents_fts_reconcile_state SET due_at = ? WHERE version = ?')
      .run(Date.now() - 1, SONICJS_VERSION)

    const reconcile = vi
      .spyOn(MigrationService.prototype, 'reconcileFtsKeys')
      .mockRejectedValueOnce(new Error('reconcile boom'))
      .mockResolvedValue(undefined)

    await app.request('/', {}, { DB: db, CACHE_KV: kv })
    await vi.waitFor(() => expect(reconcile).toHaveBeenCalledTimes(1))
    await vi.waitFor(() => {
      const row = db.raw
        .prepare('SELECT status, due_at, claim_token FROM documents_fts_reconcile_state WHERE version = ?')
        .get(SONICJS_VERSION)
      expect(row.status).toBe('due')
      expect(row.claim_token).toBeNull()
      expect(row.due_at).toBeGreaterThan(Date.now() - 1000)
    })

    // Before the retry deadline the warm path does not re-run reconciliation.
    resetBootstrap()
    _setBootstrapTimingForTests({ ftsReconcileCheckMs: 0 })
    await app.request('/', {}, { DB: db, CACHE_KV: kv })
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(reconcile).toHaveBeenCalledTimes(1)

    // Once the retry deadline passes, the next warm request retries and completes.
    resetBootstrap()
    _setBootstrapTimingForTests({ ftsReconcileCheckMs: 0 })
    db.raw
      .prepare('UPDATE documents_fts_reconcile_state SET due_at = ? WHERE version = ?')
      .run(Date.now() - 1, SONICJS_VERSION)
    await makeApp().request('/', {}, { DB: db, CACHE_KV: kv })
    await vi.waitFor(() => expect(reconcile).toHaveBeenCalledTimes(2))
    await vi.waitFor(() =>
      expect(
        db.raw
          .prepare('SELECT status FROM documents_fts_reconcile_state WHERE version = ?')
          .get(SONICJS_VERSION),
      ).toEqual({ status: 'done' }),
    )
  })

  it('repairs a missing FTS reconcile state table before honoring a cached marker', async () => {
    const kv = makeKv()
    await makeApp().request('/', {}, { DB: db, CACHE_KV: kv })
    expect(kv.store.get(MARKER)).toBe('1')
    db.raw.prepare('DROP TABLE documents_fts_reconcile_state').run()

    resetBootstrap()
    const res = await makeApp().request('/', {}, { DB: db, CACHE_KV: kv })
    expect(res.status).toBe(200)
    expect(
      db.raw
        .prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table' AND name = 'documents_fts_reconcile_state'")
        .get().n,
    ).toBe(1)
  })

  it('keys reconciliation state by deployment identity instead of request host, and resets for a new deployment', async () => {
    _setBootstrapTimingForTests({ ftsReconcileGraceMs: 0, ftsReconcileCheckMs: 0 })
    const kv = makeKv()
    const app = makeApp()
    const envA = { DB: db, CACHE_KV: kv, DEPLOYMENT_ID: 'deploy-a' }
    await app.request('/', { headers: { host: 'first.example' } }, envA)
    await vi.waitFor(() => {
      expect(
        db.raw
          .prepare('SELECT deployment_id, status, due_at FROM documents_fts_reconcile_state WHERE version = ?')
          .get(SONICJS_VERSION),
      ).toEqual({ deployment_id: 'deploy-a', status: 'done', due_at: null })
    })

    const reconcile = vi.spyOn(MigrationService.prototype, 'reconcileFtsKeys').mockResolvedValue(undefined)

    // A warm request on a different Host for the same deployment must not create another state row,
    // reset the completed state, or schedule a periodic rebuild for the same deployment identity.
    await app.request('/', { headers: { host: 'untrusted.example' } }, envA)
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(reconcile).not.toHaveBeenCalled()
    expect(
      db.raw.prepare('SELECT COUNT(*) AS n FROM documents_fts_reconcile_state').get().n,
    ).toBe(1)
    expect(
      db.raw
        .prepare('SELECT deployment_id, status, due_at FROM documents_fts_reconcile_state WHERE version = ?')
        .get(SONICJS_VERSION),
    ).toEqual({ deployment_id: 'deploy-a', status: 'done', due_at: null })

    // A later rollout at the same package version resets the row to due and reconciles again.
    _setBootstrapTimingForTests({ ftsReconcileGraceMs: 0, ftsReconcileCheckMs: 0 })
    await app.request(
      '/',
      { headers: { host: 'untrusted.example' } },
      { DB: db, CACHE_KV: kv, DEPLOYMENT_ID: 'deploy-b' },
    )
    await vi.waitFor(() => expect(reconcile).toHaveBeenCalledTimes(1))
    await vi.waitFor(() => {
      expect(
        db.raw
          .prepare('SELECT deployment_id, status FROM documents_fts_reconcile_state WHERE version = ?')
          .get(SONICJS_VERSION),
      ).toEqual({ deployment_id: 'deploy-b', status: 'done' })
    })
  })

  it('re-arms a completed reconciliation after the cooldown when no deployment identity exists', async () => {
    _setBootstrapTimingForTests({ ftsReconcileGraceMs: 0, ftsReconcileCheckMs: 0 })
    const kv = makeKv()
    const app = makeApp()
    await app.request('/', {}, { DB: db, CACHE_KV: kv })
    await vi.waitFor(() => {
      expect(
        db.raw
          .prepare('SELECT status FROM documents_fts_reconcile_state WHERE version = ?')
          .get(SONICJS_VERSION),
      ).toEqual({ status: 'done' })
    })

    const reconcile = vi.spyOn(MigrationService.prototype, 'reconcileFtsKeys').mockResolvedValue(undefined)
    // Simulate the re-arm deadline elapsing.
    db.raw
      .prepare('UPDATE documents_fts_reconcile_state SET due_at = ? WHERE version = ?')
      .run(Date.now() - 1, SONICJS_VERSION)
    _setBootstrapTimingForTests({ ftsReconcileGraceMs: 0, ftsReconcileCheckMs: 0 })
    await app.request('/', {}, { DB: db, CACHE_KV: kv })
    await vi.waitFor(() => expect(reconcile).toHaveBeenCalledTimes(1))
    await vi.waitFor(() => {
      expect(
        db.raw
          .prepare('SELECT status, due_at FROM documents_fts_reconcile_state WHERE version = ?')
          .get(SONICJS_VERSION),
      ).toMatchObject({ status: 'done', due_at: expect.any(Number) })
    })
  })

  it('arms a cooldown when deployment identity disappears after an identified completion', async () => {
    _setBootstrapTimingForTests({
      ftsReconcileGraceMs: 0,
      ftsReconcileCheckMs: 0,
      ftsReconcileRearmMs: 60_000,
    })
    const kv = makeKv()
    const app = makeApp()
    await app.request('/', {}, { DB: db, CACHE_KV: kv, DEPLOYMENT_ID: 'deploy-a' })
    await vi.waitFor(() => {
      expect(
        db.raw
          .prepare('SELECT deployment_id, status, due_at FROM documents_fts_reconcile_state WHERE version = ?')
          .get(SONICJS_VERSION),
      ).toEqual({ deployment_id: 'deploy-a', status: 'done', due_at: null })
    })

    const reconcile = vi.spyOn(MigrationService.prototype, 'reconcileFtsKeys').mockResolvedValue(undefined)
    const before = Date.now()
    await app.request('/', {}, { DB: db, CACHE_KV: kv })
    await vi.waitFor(() => {
      const row = db.raw
        .prepare('SELECT deployment_id, status, due_at FROM documents_fts_reconcile_state WHERE version = ?')
        .get(SONICJS_VERSION)
      expect(row).toMatchObject({ deployment_id: '', status: 'due' })
      expect(row.due_at).toBeGreaterThanOrEqual(before + 60_000)
    })
    await new Promise((resolve) => setTimeout(resolve, 0))
    expect(reconcile).not.toHaveBeenCalled()

    // Once the deployment-less cooldown elapses, reconciliation resumes.
    resetBootstrap()
    _setBootstrapTimingForTests({
      ftsReconcileGraceMs: 0,
      ftsReconcileCheckMs: 0,
      ftsReconcileRearmMs: 60_000,
    })
    db.raw
      .prepare('UPDATE documents_fts_reconcile_state SET due_at = ? WHERE version = ?')
      .run(Date.now() - 1, SONICJS_VERSION)
    await makeApp().request('/', {}, { DB: db, CACHE_KV: kv })
    await vi.waitFor(() => expect(reconcile).toHaveBeenCalledTimes(1))
    await vi.waitFor(() => {
      expect(
        db.raw
          .prepare('SELECT status, due_at FROM documents_fts_reconcile_state WHERE version = ?')
          .get(SONICJS_VERSION),
      ).toMatchObject({ status: 'done', due_at: expect.any(Number) })
    })
  })

  it('still takes the fast path over a seeded database', async () => {
    const kv = makeKv()
    await makeApp().request('/', {}, { DB: db, CACHE_KV: kv })
    expect(kv.store.get(MARKER)).toBe('1')

    resetBootstrap() // a new isolate
    const schema = vi.spyOn(MigrationService.prototype, 'ensureSchemaCompatibility')
    const res = await makeApp().request('/', {}, { DB: db, CACHE_KV: kv })
    expect(res.status).toBe(200)
    expect(schema).not.toHaveBeenCalled()
  })
})

describe('core plugin install failure', () => {
  it('keeps the KV marker unwritten', async () => {
    vi.spyOn(PluginService.prototype, 'installPlugin').mockRejectedValue(new Error('install failed'))
    const kv = makeKv()

    const res = await makeApp({}).request('/', {}, { DB: db, CACHE_KV: kv })
    expect(res.status).toBe(200)
    expect(kv.store.has(MARKER)).toBe(false)
  })

  it('writes the marker when every core plugin installs', async () => {
    const kv = makeKv()
    await makeApp({}).request('/', {}, { DB: db, CACHE_KV: kv })
    expect(kv.store.get(MARKER)).toBe('1')
    expect(
      count(db, "SELECT COUNT(*) AS n FROM documents WHERE type_id = 'plugin' AND slug = 'core-auth'"),
    ).toBe(1)
  })
})

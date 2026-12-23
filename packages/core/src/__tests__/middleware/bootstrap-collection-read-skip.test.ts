import { describe, it, expect, vi, beforeEach } from 'vitest'

// Read-path skip guard.
//
// `GET /api/collections` and `GET /api/collections/:collection/content` only
// read already-synced D1 tables, but on a cold isolate they used to wait for
// the whole bootstrap first — schema repairs, document-type sync,
// RBAC/plugin seeding, ~90 serial D1 round trips. On a low-traffic
// deployment most real requests hit a cold isolate somewhere, and the
// measured 1-3s before the content query intermittently exceeded a 2500ms
// downstream timeout, dropping content from a sitemap. The KV fast path does
// not save these reads either: it still costs KV reads plus a seed check, and
// it is absent entirely when CACHE_KV is not bound.
//
// The pieces of bootstrap these routes do need are the in-memory collection
// registry (`/api/collections` lists from it and
// `/api/collections/:collection/content` resolves the collection from it)
// and the CACHE_KV wiring (without it the cache stays memory-only on a
// read-only isolate). Skipping bootstrap without populating the registry
// from code config would serve an empty list (and 404s) on a cold isolate,
// so these tests assert all of it: no KV/D1 bootstrap work, the registry
// populated, and the cache wired.
//
// The skip is exact-path and, for content, anonymous-only: other descendants
// of `/api/collections/` may be plugin routes that need bootstrap, and a
// signed-in content read checks access against `document_types.settings` in
// D1, which only the skipped document-type sync refreshes from
// `collection.access` — serving it from the skip could honour a grant the
// deployed config removed.

const state = vi.hoisted(() => ({
  registered: [] as Array<{ name: string }>,
  loadCalls: 0,
  failNextLoad: false,
  kvWiringArgs: [] as unknown[],
  catalogWiringArgs: [] as unknown[],
  catalogLoadCalls: 0,
}))

vi.mock('../../services/collection-loader', () => ({
  loadCollectionConfigs: vi.fn(async () => {
    state.loadCalls += 1
    if (state.failNextLoad) {
      state.failNextLoad = false
      throw new Error('config load failed')
    }
    return [{ name: 'blog_post', displayName: 'Blog Post', schema: {} }]
  }),
}))
vi.mock('../../services/collection-registry', () => ({
  getCollectionRegistry: () => ({
    register: (configs: Array<{ name: string }>) => {
      state.registered = configs
    },
    size: () => state.registered.length,
    listActive: () => state.registered,
  }),
}))
vi.mock('../../services/document-types-seed', () => ({
  bootstrapDocumentTypes: vi.fn(async () => {}),
  autoRegisterCollectionDocumentTypes: vi.fn(async () => {}),
  bootstrapDefaultContent: vi.fn(async () => {}),
}))
vi.mock('../../plugins/cache/services/cache', () => ({
  setGlobalKVNamespace: vi.fn((kv: unknown) => {
    state.kvWiringArgs.push(kv)
  }),
}))
vi.mock('../../plugins/cache/services/catalog', () => ({
  setGlobalCatalogKv: vi.fn((kv: unknown) => {
    state.catalogWiringArgs.push(kv)
  }),
  loadKvCatalog: vi.fn(async () => {
    state.catalogLoadCalls += 1
  }),
}))

type Probe = { kvGets: string[]; d1Queries: string[] }

function makeContext(
  method: string,
  path: string,
  probe: Probe,
  env: Record<string, string> = {},
  headers: Record<string, string> = {},
) {
  return {
    env: {
      JWT_SECRET: 'a-strong-random-secret-value-for-tests',
      CORS_ORIGINS: 'http://localhost:8787',
      ENVIRONMENT: 'development',
      ...env,
      DB: {
        prepare(sql: string) {
          probe.d1Queries.push(sql)
          return {
            bind: () => this,
            first: async () => ({ n: 1, roles: 1, auth: 1 }),
            all: async () => ({ results: [] }),
            run: async () => ({}),
          }
        },
        batch: async () => [],
      },
      // Present and already flagged: even the KV fast path must not be
      // consulted for a collection read.
      CACHE_KV: {
        get: async (key: string) => {
          probe.kvGets.push(key)
          return '1'
        },
        put: async () => {},
        delete: async () => {},
      },
    },
    req: {
      method,
      path,
      url: `https://sonicjs-pr-demo.workers.dev${path}`,
      header: (name: string) =>
        name.toLowerCase() === 'host'
          ? 'sonicjs-pr-demo.workers.dev'
          : headers[name.toLowerCase()],
    },
    executionCtx: { waitUntil: () => {} },
    set: () => {},
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- minimal Hono context stand-in
  } as any
}

async function freshMiddleware() {
  // `bootstrapComplete` and the read-path registry holder are per-isolate
  // module globals, so each case needs the module re-evaluated.
  vi.resetModules()
  state.registered = []
  state.loadCalls = 0
  state.failNextLoad = false
  state.kvWiringArgs = []
  state.catalogWiringArgs = []
  state.catalogLoadCalls = 0
  const { bootstrapMiddleware } = await import('../../middleware/bootstrap')
  return bootstrapMiddleware({})
}

async function run(
  mw: Awaited<ReturnType<typeof freshMiddleware>>,
  method: string,
  path: string,
  env: Record<string, string> = {},
  headers: Record<string, string> = {},
) {
  const probe: Probe = { kvGets: [], d1Queries: [] }
  let nextCalled = false
  const context = makeContext(method, path, probe, env, headers)
  await mw(context, async () => {
    nextCalled = true
  })
  return { ...probe, nextCalled, cacheKv: context.env.CACHE_KV }
}

describe('bootstrapMiddleware skips bootstrap for read-only collection reads', () => {
  beforeEach(() => {
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    vi.spyOn(console, 'log').mockImplementation(() => {})
    vi.spyOn(console, 'error').mockImplementation(() => {})
  })

  const reads = [
    ['the collection list', 'GET', '/api/collections'],
    ['collection content', 'GET', '/api/collections/blog_post/content'],
    ['a HEAD on the collection list', 'HEAD', '/api/collections'],
    ['a HEAD on collection content', 'HEAD', '/api/collections/blog_post/content'],
  ] as const

  for (const [label, method, path] of reads) {
    it(`${label} (${method} ${path}) touches neither KV nor D1 and populates the registry`, async () => {
      const mw = await freshMiddleware()
      const { kvGets, d1Queries, nextCalled } = await run(mw, method, path)
      expect(kvGets).toEqual([])
      expect(d1Queries).toEqual([])
      expect(nextCalled).toBe(true)
      // Without this the route would serve an empty list on a cold isolate.
      expect(state.registered.map((c) => c.name)).toEqual(['blog_post'])
    })
  }

  it('loads the registry once across concurrent cold reads', async () => {
    // Both reads start before either finishes, while the registry is still
    // empty — only the shared in-flight promise keeps this to one load. A
    // sequential pair would pass on the populated-registry check alone.
    const mw = await freshMiddleware()
    const [list, content] = await Promise.all([
      run(mw, 'GET', '/api/collections'),
      run(mw, 'GET', '/api/collections/blog_post/content'),
    ])
    expect(list.nextCalled).toBe(true)
    expect(content.nextCalled).toBe(true)
    expect(state.loadCalls).toBe(1)
    expect(state.registered.map((c) => c.name)).toEqual(['blog_post'])
  })

  it('loads the registry once across repeated cold reads', async () => {
    const mw = await freshMiddleware()
    await run(mw, 'GET', '/api/collections')
    await run(mw, 'GET', '/api/collections/blog_post/content')
    expect(state.loadCalls).toBe(1)
  })

  it('wires CACHE_KV into the cache exactly once, without reading KV', async () => {
    // A read-only isolate never reaches the bootstrap paths that connect
    // the cache to CACHE_KV; without this the enabled cache silently stays
    // memory-only. The setters perform no KV reads, so the skip still
    // touches neither KV nor D1 on the critical path.
    const mw = await freshMiddleware()
    const first = await run(mw, 'GET', '/api/collections/blog_post/content')
    const second = await run(mw, 'GET', '/api/collections')
    expect(first.kvGets).toEqual([])
    expect(second.kvGets).toEqual([])

    // Exactly once, and with the first request's CACHE_KV binding itself —
    // a setter called with anything else (undefined, a stale binding)
    // would leave the cache unwired while still counting as a call.
    expect(state.kvWiringArgs).toHaveLength(1)
    expect(state.kvWiringArgs[0]).toBe(first.cacheKv)
    expect(state.catalogWiringArgs).toHaveLength(1)
    expect(state.catalogWiringArgs[0]).toBe(first.cacheKv)
    expect(state.catalogLoadCalls).toBe(1)
  })

  it('still bootstraps for a write to the same prefix', async () => {
    // Negative control: the skip is read-only. A POST must run the normal
    // path (here: the KV fast path), or sync would never happen.
    const mw = await freshMiddleware()
    const { kvGets, nextCalled } = await run(mw, 'POST', '/api/collections')
    expect(kvGets.length).toBeGreaterThan(0)
    expect(nextCalled).toBe(true)
  })

  it('does not skip look-alike paths outside the collections prefix', async () => {
    const mw = await freshMiddleware()
    const { kvGets } = await run(mw, 'GET', '/api/collections-archive')
    expect(kvGets.length).toBeGreaterThan(0)
  })

  const descendants = [
    '/api/collections/blog_post',
    '/api/collections/blog_post/content/extra',
    '/api/collections/blog_post/export',
    '/api/collections//content',
  ] as const

  for (const path of descendants) {
    it(`does not skip other descendants of the prefix (GET ${path})`, async () => {
      // Only the list and `/:collection/content` are bootstrap-free. Any
      // other descendant may be a plugin route that needs schema repairs
      // and seeding, so it takes the normal path.
      const mw = await freshMiddleware()
      const { kvGets, nextCalled } = await run(mw, 'GET', path)
      expect(kvGets.length).toBeGreaterThan(0)
      expect(nextCalled).toBe(true)
    })
  }

  const credentialHeaders = [
    ['a session cookie', { cookie: 'better-auth.session_token=abc' }],
    ['an Authorization header', { authorization: 'Bearer some-token' }],
    ['an x-api-key header', { 'x-api-key': 'sk_some-key' }],
  ] as const

  for (const [label, headers] of credentialHeaders) {
    it(`does not skip a content read carrying ${label}`, async () => {
      // Signed-in access checks read `document_types.settings` from D1;
      // only the skipped document-type sync refreshes those settings from
      // `collection.access`. A credentialed read must take the normal path
      // so a removed grant stops being honoured.
      const mw = await freshMiddleware()
      const { kvGets, nextCalled } = await run(
        mw,
        'GET',
        '/api/collections/blog_post/content',
        {},
        headers,
      )
      expect(kvGets.length).toBeGreaterThan(0)
      expect(nextCalled).toBe(true)
    })
  }

  it('still skips the collection list for a credentialed request', async () => {
    // The list route reads only the registry and never consults access
    // settings, so credentials do not change its answer.
    const mw = await freshMiddleware()
    const { kvGets, d1Queries, nextCalled } = await run(mw, 'GET', '/api/collections', {}, {
      cookie: 'better-auth.session_token=abc',
    })
    expect(kvGets).toEqual([])
    expect(d1Queries).toEqual([])
    expect(nextCalled).toBe(true)
  })

  it('still fails closed on a bad production JWT_SECRET', async () => {
    const mw = await freshMiddleware()
    await expect(
      run(mw, 'GET', '/api/collections', { ENVIRONMENT: 'production', JWT_SECRET: '' }),
    ).rejects.toThrow(/JWT_SECRET/)
  })

  it('serves the read and retries the registry load after a load failure', async () => {
    const mw = await freshMiddleware()
    state.failNextLoad = true
    const first = await run(mw, 'GET', '/api/collections')
    expect(first.nextCalled).toBe(true)
    expect(first.kvGets).toEqual([])
    expect(state.registered).toEqual([])

    const second = await run(mw, 'GET', '/api/collections')
    expect(second.nextCalled).toBe(true)
    expect(state.registered.map((c) => c.name)).toEqual(['blog_post'])
    expect(state.loadCalls).toBe(2)
  })
})

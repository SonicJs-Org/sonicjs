import { describe, it, expect, beforeEach, vi } from 'vitest'
import {
  setGlobalCatalogKv,
  loadKvCatalog,
  clearKvCatalog,
  clearCatalog,
  getCatalogStats,
  getCatalog,
  type CatalogEntry,
} from '../services/catalog'

function entry(i: number): CatalogEntry {
  return { cacheKey: `k${i}`, collection: 'blog_post', path: '/api/blog-posts', queryString: '', hits: 1, misses: 0, staleServes: 0, lastSeen: i, firstSeen: i }
}

// Mock KV holding `count` catalog entries, paged like KV (up to 1000 keys per list call).
function mockKv(count: number, pageSize = 1000) {
  const names = Array.from({ length: count }, (_, i) => `_catalog:${String(i).padStart(6, '0')}`)
  const store = new Map(names.map((n, i) => [n, entry(i)]))
  return {
    store,
    list: vi.fn(async ({ cursor }: { prefix: string; cursor?: string }) => {
      const start = cursor ? Number(cursor) : 0
      const keys = names.slice(start, start + pageSize).map(name => ({ name }))
      const end = start + keys.length
      return end < names.length ? { keys, list_complete: false, cursor: String(end) } : { keys, list_complete: true }
    }),
    get: vi.fn(async (keys: string[]) => new Map(keys.map(k => [k, store.get(k) ?? null]))),
    put: vi.fn(),
    delete: vi.fn(async (k: string) => { store.delete(k) }),
  }
}

const kvOps = (kv: ReturnType<typeof mockKv>) => kv.list.mock.calls.length + kv.get.mock.calls.length + kv.delete.mock.calls.length

describe('URL catalog KV persistence', () => {
  beforeEach(() => clearCatalog())

  it('loads entries from every list page using bulk reads', async () => {
    const kv = mockKv(1200)
    setGlobalCatalogKv(kv)
    await loadKvCatalog()

    expect(kv.list).toHaveBeenCalledTimes(2)
    expect(kv.list).toHaveBeenLastCalledWith({ prefix: '_catalog:', cursor: '1000' })
    expect(kv.get).toHaveBeenCalledTimes(12)
    expect(kv.get.mock.calls.every(([keys]) => keys.length <= 100)).toBe(true)
    // In-memory catalog keeps the 500 most recently seen entries.
    expect(getCatalogStats().totalEntries).toBe(500)
    expect(getCatalog({ limit: 1000 }).map(e => e.lastSeen).sort((a, b) => a - b)[0]).toBe(700)
  })

  it('stays within the per-invocation KV operation budget', async () => {
    const kv = mockKv(200_000)
    setGlobalCatalogKv(kv)
    await loadKvCatalog()
    expect(kvOps(kv)).toBeLessThanOrEqual(900)
  })

  it('clears entries across list pages', async () => {
    const kv = mockKv(150, 100)
    setGlobalCatalogKv(kv)
    expect(await clearKvCatalog()).toEqual({ cleared: 150, remaining: false })
    expect(kv.list).toHaveBeenCalledTimes(2)
    expect(kv.store.size).toBe(0)
  })

  it('reports remaining entries when a clear would exceed the operation budget', async () => {
    const kv = mockKv(2500)
    setGlobalCatalogKv(kv)

    const first = await clearKvCatalog()
    expect(first.remaining).toBe(true)
    expect(kvOps(kv)).toBeLessThanOrEqual(900)
    expect(kv.store.size).toBe(2500 - first.cleared)
  })

  it('counts the deletes that succeed when another delete fails', async () => {
    const kv = mockKv(10)
    kv.delete.mockImplementation(async (k: string) => {
      if (k.endsWith('03')) throw new Error('kv delete failed')
      kv.store.delete(k)
    })
    setGlobalCatalogKv(kv)
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {})

    expect(await clearKvCatalog()).toEqual({ cleared: 9, remaining: true })
    expect(kv.store.size).toBe(1)
    errSpy.mockRestore()
  })
})

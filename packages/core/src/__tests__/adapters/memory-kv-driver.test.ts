import { describe, it, expect, beforeEach, vi } from 'vitest'
import { createMemoryKVDriver } from '../../adapters/kv/memory-kv-driver'
import type { KVDriver } from '../../adapters/kv/memory-kv-driver'

let kv: KVDriver

beforeEach(() => {
  kv = createMemoryKVDriver()
})

describe('memory KV driver — get / put', () => {
  it('stores and retrieves a string value', async () => {
    await kv.put('key1', 'hello')
    const val = await kv.get('key1')
    expect(val).toBe('hello')
  })

  it('returns null for missing key', async () => {
    const val = await kv.get('no-such-key')
    expect(val).toBeNull()
  })

  it('get with json type parses the value', async () => {
    await kv.put('obj', JSON.stringify({ x: 42 }))
    const val = await kv.get<{ x: number }>('obj', 'json')
    expect(val?.x).toBe(42)
  })

  it('overwrites existing value', async () => {
    await kv.put('k', 'first')
    await kv.put('k', 'second')
    const val = await kv.get('k')
    expect(val).toBe('second')
  })
})

describe('memory KV driver — TTL / expiry', () => {
  it('returns null after expirationTtl elapses', async () => {
    await kv.put('ttl-key', 'expires', { expirationTtl: 0.001 }) // 1 ms
    await new Promise(r => setTimeout(r, 10))
    const val = await kv.get('ttl-key')
    expect(val).toBeNull()
  })

  it('returns value before expirationTtl elapses', async () => {
    await kv.put('live-key', 'alive', { expirationTtl: 3600 })
    const val = await kv.get('live-key')
    expect(val).toBe('alive')
  })
})

describe('memory KV driver — delete', () => {
  it('removes a key', async () => {
    await kv.put('del-key', 'val')
    await kv.delete('del-key')
    const val = await kv.get('del-key')
    expect(val).toBeNull()
  })

  it('delete on missing key is a no-op', async () => {
    await expect(kv.delete('ghost')).resolves.toBeUndefined()
  })
})

describe('memory KV driver — list', () => {
  it('lists all keys without prefix filter', async () => {
    await kv.put('a:1', 'x')
    await kv.put('a:2', 'y')
    await kv.put('b:1', 'z')
    const result = await kv.list()
    const names = result.keys.map(k => k.name)
    expect(names).toContain('a:1')
    expect(names).toContain('a:2')
    expect(names).toContain('b:1')
  })

  it('filters keys by prefix', async () => {
    await kv.put('rbac:perms:user-1', 'p1')
    await kv.put('rbac:perms:user-2', 'p2')
    await kv.put('cache:something', 'c')
    const result = await kv.list({ prefix: 'rbac:perms:' })
    const names = result.keys.map(k => k.name)
    expect(names).toContain('rbac:perms:user-1')
    expect(names).toContain('rbac:perms:user-2')
    expect(names).not.toContain('cache:something')
  })

  it('does not list expired keys', async () => {
    await kv.put('exp-key', 'v', { expirationTtl: 0.001 })
    await new Promise(r => setTimeout(r, 10))
    const result = await kv.list()
    expect(result.keys.map(k => k.name)).not.toContain('exp-key')
  })

  it('paginates stably across cursors when each page is deleted before the next request', async () => {
    // Insert out of sorted order to verify cursor continuation is independent of insertion order
    const expected: string[] = []
    for (let i = 24; i >= 0; i--) {
      const name = `item:${String(i).padStart(2, '0')}`
      expected.push(name)
      await kv.put(name, `v-${i}`)
    }
    expected.sort()

    const seen: string[] = []
    let cursor: string | undefined
    do {
      const page = await kv.list({ prefix: 'item:', limit: 10, cursor })
      for (const k of page.keys) {
        seen.push(k.name)
        await kv.delete(k.name)
      }
      cursor = page.list_complete ? undefined : page.cursor
    } while (cursor)

    expect(seen).toEqual(expected)
    const remaining = await kv.list({ prefix: 'item:' })
    expect(remaining.keys).toEqual([])
    expect(remaining.list_complete).toBe(true)
  })

  it('continues pagination cleanly when later keys expire between pages', async () => {
    vi.useFakeTimers()
    try {
      vi.setSystemTime(new Date('2026-01-01T00:00:00Z'))
      await kv.put('k:01', 'v1')
      await kv.put('k:02', 'v2', { expirationTtl: 10 })
      await kv.put('k:03', 'v3')
      await kv.put('k:04', 'v4')

      const page1 = await kv.list({ prefix: 'k:', limit: 1 })
      expect(page1.keys.map(k => k.name)).toEqual(['k:01'])
      expect(page1.list_complete).toBe(false)
      // Prove k:02 was still alive during page 1 before advancing time past TTL
      expect(await kv.get('k:02')).toBe('v2')

      vi.advanceTimersByTime(11_000)

      const page2 = await kv.list({ prefix: 'k:', limit: 2, cursor: page1.cursor })
      expect(page2.keys.map(k => k.name)).toEqual(['k:03', 'k:04'])
      expect(page2.list_complete).toBe(true)
    } finally {
      vi.useRealTimers()
    }
  })

  it('orders and paginates Unicode keys by UTF-8 bytes rather than UTF-16 code units', async () => {
    // U+FF01 ('！') has UTF-8 [0xEF 0xBC 0x81] < U+1F600 ('😀') UTF-8 [0xF0 0x9F 0x98 0x80],
    // whereas in UTF-16 the surrogate 0xD83D sorts before 0xFF01.
    await kv.put('u:😀', 'emoji')
    await kv.put('u:\uFF01', 'fullwidth-bang')

    const page1 = await kv.list({ prefix: 'u:', limit: 1 })
    expect(page1.keys.map(k => k.name)).toEqual(['u:\uFF01'])
    expect(page1.list_complete).toBe(false)

    const page2 = await kv.list({ prefix: 'u:', limit: 1, cursor: page1.cursor })
    expect(page2.keys.map(k => k.name)).toEqual(['u:😀'])
    expect(page2.list_complete).toBe(true)
  })
})

describe('memory KV driver — getWithMetadata', () => {
  it('returns value and null metadata', async () => {
    await kv.put('meta-key', JSON.stringify({ foo: 'bar' }))
    const result = await kv.getWithMetadata<{ foo: string }>('meta-key', 'json')
    expect(result.value?.foo).toBe('bar')
    expect(result.metadata).toBeNull()
  })
})

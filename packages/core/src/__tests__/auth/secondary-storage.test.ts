import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import type { KVNamespace } from '@cloudflare/workers-types'
import { createSecondaryStorage } from '../../auth/secondary-storage'

/** Map-backed KV that records the options passed to `put`. */
function fakeKv() {
  const data = new Map<string, string>()
  const puts: { key: string; options?: { expirationTtl?: number } }[] = []
  const kv = {
    get: async (k: string) => data.get(k) ?? null,
    put: async (k: string, v: string, options?: { expirationTtl?: number }) => {
      puts.push({ key: k, options })
      data.set(k, v)
    },
    delete: async (k: string) => void data.delete(k),
  } as unknown as KVNamespace
  return { kv, data, puts }
}

afterEach(() => vi.restoreAllMocks())

describe('createSecondaryStorage', () => {
  it('returns undefined without a KV binding, so Better Auth keeps sessions in D1', () => {
    expect(createSecondaryStorage(undefined)).toBeUndefined()
  })

  it('round-trips get/set/delete', async () => {
    const { kv } = fakeKv()
    const s = createSecondaryStorage(kv)!
    await s.set('k', 'v')
    expect(await s.get('k')).toBe('v')
    await s.delete('k')
    expect(await s.get('k')).toBeNull()
  })

  it('clamps a sub-60s TTL to KV’s minimum instead of failing', async () => {
    const { kv, puts } = fakeKv()
    const s = createSecondaryStorage(kv)!
    await s.set('short', 'v', 10)
    await s.set('long', 'v', 600)
    await s.set('forever', 'v')
    expect(puts.map((p) => p.options?.expirationTtl)).toEqual([60, 600, undefined])
  })

  it('deletes immediately when ttl is zero or negative instead of clamping', async () => {
    const { kv, data, puts } = fakeKv()
    const s = createSecondaryStorage(kv)!
    await s.set('a', 'v')
    await s.set('a', 'v', 0)
    expect(data.has('a')).toBe(false)
    await s.set('b', 'v')
    await s.set('b', 'v', -5)
    expect(data.has('b')).toBe(false)
    expect(puts.map((p) => p.options?.expirationTtl)).toEqual([undefined, undefined])
  })

  it('getAndDelete returns the value once and warns that KV cannot do it atomically', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const { kv } = fakeKv()
    const s = createSecondaryStorage(kv)!
    await s.set('t', 'once')
    expect(await s.getAndDelete!('t')).toBe('once')
    expect(await s.getAndDelete!('t')).toBeNull()
    expect(warn).toHaveBeenCalledTimes(1)
    expect(String(warn.mock.calls[0]![0])).toMatch(/storeInDatabase/)
  })

  it('increment throws with an actionable message rather than counting non-atomically', async () => {
    const { kv } = fakeKv()
    const s = createSecondaryStorage(kv)!
    await expect(s.increment!('rl', 60)).rejects.toThrow(/rateLimit\.storage/)
  })

  describe('KV write limit', () => {
    const tooMany = () => new Error('KV PUT failed: 429 Too Many Requests')

    beforeEach(() => void vi.useFakeTimers())
    afterEach(() => void vi.useRealTimers())

    it.each(['set', 'set with ttl', 'set with zero ttl', 'delete', 'getAndDelete'])('%s waits and tries again after a 429', async (op) => {
      const { kv, data } = fakeKv()
      data.set('k', 'old')
      const method = op === 'set' || op === 'set with ttl' ? 'put' : 'delete'
      const write = vi.spyOn(kv, method as 'put').mockRejectedValueOnce(tooMany())
      const s = createSecondaryStorage(kv)!
      vi.spyOn(console, 'warn').mockImplementation(() => {})

      const done = {
        set: () => s.set('k', 'new'),
        'set with ttl': () => s.set('k', 'new', 600),
        'set with zero ttl': () => s.set('k', 'new', 0),
        delete: () => s.delete('k'),
        getAndDelete: () => s.getAndDelete!('k'),
      }[op]!()
      await vi.advanceTimersByTimeAsync(999)
      expect(write).toHaveBeenCalledTimes(1)
      await vi.runAllTimersAsync()
      await done

      expect(write).toHaveBeenCalledTimes(2)
      expect(data.get('k')).toBe(method === 'put' ? 'new' : undefined)
    })

    it('gives up after three retries and reports the error', async () => {
      const { kv } = fakeKv()
      const put = vi.spyOn(kv, 'put').mockRejectedValue(tooMany())
      const result = expect(createSecondaryStorage(kv)!.set('k', 'v')).rejects.toThrow(/429/)
      await vi.runAllTimersAsync()
      await result
      expect(put).toHaveBeenCalledTimes(4)
    })

    it('does not retry other errors', async () => {
      const { kv } = fakeKv()
      const put = vi.spyOn(kv, 'put').mockRejectedValue(new Error('KV PUT failed: 500 Internal Server Error'))
      await expect(createSecondaryStorage(kv)!.set('k', 'v')).rejects.toThrow(/500/)
      expect(put).toHaveBeenCalledTimes(1)
    })
  })
})

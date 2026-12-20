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

    const LIST = 'active-sessions-u1'

    it.each(['set', 'set with ttl', 'set with zero ttl', 'delete', 'getAndDelete'])('%s of the session list waits and tries again after a 429', async (op) => {
      const { kv, data } = fakeKv()
      data.set(LIST, 'old')
      const method = op === 'set' || op === 'set with ttl' ? 'put' : 'delete'
      const write = vi.spyOn(kv, method as 'put').mockRejectedValueOnce(tooMany())
      const s = createSecondaryStorage(kv)!
      vi.spyOn(console, 'warn').mockImplementation(() => {})

      const done = {
        set: () => s.set(LIST, 'new'),
        'set with ttl': () => s.set(LIST, 'new', 600),
        'set with zero ttl': () => s.set(LIST, 'new', 0),
        delete: () => s.delete(LIST),
        getAndDelete: () => s.getAndDelete!(LIST),
      }[op]!()
      await vi.advanceTimersByTimeAsync(999)
      expect(write).toHaveBeenCalledTimes(1)
      // The retry waits 1 to 1.5 seconds.
      await vi.advanceTimersByTimeAsync(501)
      expect(write).toHaveBeenCalledTimes(2)
      await done

      expect(data.get(LIST)).toBe(method === 'put' ? 'new' : undefined)
    })

    // A retry would read these back first, and a stale read could undo a sign-out.
    it.each(['token-1', 'revoked-sessions-before-u1'])('does not retry a write to %s', async (key) => {
      const { kv } = fakeKv()
      const put = vi.spyOn(kv, 'put').mockRejectedValue(tooMany())
      const result = expect(createSecondaryStorage(kv)!.set(key, '200', 600)).rejects.toThrow(/429/)
      await vi.runAllTimersAsync()
      await result
      expect(put).toHaveBeenCalledTimes(1)
    })

    it('gives up after eight retries and reports the error', async () => {
      const { kv } = fakeKv()
      const put = vi.spyOn(kv, 'put').mockRejectedValue(tooMany())
      const result = expect(createSecondaryStorage(kv)!.set(LIST, 'v')).rejects.toThrow(/429/)
      await vi.runAllTimersAsync()
      await result
      expect(put).toHaveBeenCalledTimes(9)
    })

    describe('a retry applies the change to the latest value', () => {
      const list = (...tokens: [string, number][]) => JSON.stringify(tokens.map(([token, expiresAt]) => ({ token, expiresAt })))
      const tokens = (raw: string | undefined) => (raw ? (JSON.parse(raw) as { token: string }[]).map((s) => s.token) : [])
      const later = Date.now() + 86_400_000

      // Reads `key`, lets another request write `theirs` (which makes our write a 429), then writes `ours`.
      async function race(key: string, before: string, theirs: string | null, write: (s: ReturnType<typeof createSecondaryStorage>) => Promise<void>) {
        const { kv, data } = fakeKv()
        data.set(key, before)
        const s = createSecondaryStorage(kv)!
        await s.get(key)
        if (theirs === null) data.delete(key)
        else data.set(key, theirs)
        vi.spyOn(kv, 'put').mockRejectedValueOnce(tooMany())
        vi.spyOn(kv, 'delete').mockRejectedValueOnce(tooMany())
        const done = write(s)
        await vi.runAllTimersAsync()
        await done
        return data
      }

      it('keeps a session another request added to the list', async () => {
        const key = 'active-sessions-u1'
        const data = await race(key, list(['s0', later]), list(['s0', later], ['a', later]), (s) => s!.set(key, list(['s0', later], ['b', later]), 600))
        expect(tokens(data.get(key)).sort()).toEqual(['a', 'b', 's0'])
      })

      it('still removes the session it removed', async () => {
        const key = 'active-sessions-u1'
        const data = await race(key, list(['s0', later], ['a', later]), list(['s0', later], ['a', later], ['b', later]), (s) => s!.set(key, list(['s0', later]), 600))
        expect(tokens(data.get(key)).sort()).toEqual(['b', 's0'])
      })

      it('does not delete a list another request has added to', async () => {
        const key = 'active-sessions-u1'
        const data = await race(key, list(['s0', later]), list(['s0', later], ['b', later]), (s) => s!.delete(key))
        expect(tokens(data.get(key))).toEqual(['b'])
      })

      it('merges each retry against the latest list, not its own earlier merge', async () => {
        const key = 'active-sessions-u1'
        const { kv, data } = fakeKv()
        data.set(key, list(['s0', later]))
        const s = createSecondaryStorage(kv)!
        await s.get(key)
        const put = vi.spyOn(kv, 'put')
        // Someone adds `a`; our write is refused. Then `a` signs out; our second write is refused too.
        data.set(key, list(['s0', later], ['a', later]))
        put.mockRejectedValueOnce(tooMany())
        put.mockImplementationOnce(async () => {
          data.set(key, list(['s0', later]))
          throw tooMany()
        })
        const done = s.set(key, list(['s0', later], ['b', later]), 600)
        await vi.runAllTimersAsync()
        await done
        expect(tokens(data.get(key)).sort()).toEqual(['b', 's0'])
      })

      it('keeps a session that arrived between two reads of the list in one request', async () => {
        const key = 'active-sessions-u1'
        const { kv, data } = fakeKv()
        data.set(key, list(['s0', later], ['a', later], ['b', later]))
        const s = createSecondaryStorage(kv)!
        await s.get(key)
        data.set(key, list(['s0', later], ['a', later], ['b', later], ['c', later]))
        await s.get(key)
        vi.spyOn(kv, 'put').mockRejectedValueOnce(tooMany())
        // Written from the first read: `a` signed out.
        const done = s.set(key, list(['s0', later], ['b', later]), 600)
        await vi.runAllTimersAsync()
        await done
        expect(tokens(data.get(key)).sort()).toEqual(['b', 'c', 's0'])
      })

      it('removes a session it added itself, as a two-factor sign-in does', async () => {
        const key = 'active-sessions-u1'
        const { kv, data } = fakeKv()
        data.set(key, list(['s0', later]))
        const s = createSecondaryStorage(kv)!
        await s.get(key)
        await s.set(key, list(['s0', later], ['t', later]), 600)
        await s.get(key)
        vi.spyOn(kv, 'put').mockRejectedValueOnce(tooMany())
        const done = s.set(key, list(['s0', later]), 600)
        await vi.runAllTimersAsync()
        await done
        expect(tokens(data.get(key))).toEqual(['s0'])
      })

      it('keeps a session it added when a stale read left it out of a later write', async () => {
        const key = 'active-sessions-u1'
        const { kv, data } = fakeKv()
        data.set(key, list(['o', later], ['s', later]))
        const s = createSecondaryStorage(kv)!
        await s.get(key)
        await s.set(key, list(['o', later], ['s', later], ['n', later]), 600)
        data.set(key, list(['o', later], ['s', later])) // this read lags the write above
        await s.get(key)
        data.set(key, list(['o', later], ['s', later], ['n', later]))
        vi.spyOn(kv, 'put').mockRejectedValueOnce(tooMany())
        // Two-factor enable: a new session, then the old one deleted.
        const done = s.set(key, list(['o', later]), 600)
        await vi.runAllTimersAsync()
        await done
        expect(tokens(data.get(key)).sort()).toEqual(['n', 'o'])
      })

      it('keeps a session another request added when two retried writes in one request merge it in', async () => {
        const key = 'active-sessions-u1'
        const { kv, data } = fakeKv()
        data.set(key, list(['a', later], ['b', later], ['c', later]))
        const s = createSecondaryStorage(kv)!
        await s.get(key)
        await s.get(key)
        data.set(key, list(['a', later], ['b', later], ['c', later], ['e', later]))
        vi.spyOn(kv, 'put').mockRejectedValueOnce(tooMany()).mockRejectedValueOnce(tooMany())
        // Sign out other sessions: one list write per session, at once.
        const done = Promise.all([s.set(key, list(['a', later], ['c', later]), 600), s.set(key, list(['a', later], ['b', later]), 600)])
        await vi.runAllTimersAsync()
        await done
        expect(tokens(data.get(key)).sort()).toEqual(['a', 'e'])
      })

      it('does not put back a session another request removed while this one refreshed it', async () => {
        const key = 'active-sessions-u1'
        const data = await race(key, list(['s0', later], ['t', later]), list(['s0', later]), (s) => s!.set(key, list(['s0', later], ['t', later + 1000]), 600))
        expect(tokens(data.get(key))).toEqual(['s0'])
      })

      it('writes the merged list with a TTL in seconds that outlasts its last session', async () => {
        const key = 'active-sessions-u1'
        const { kv, data } = fakeKv()
        data.set(key, list(['s0', later]))
        const s = createSecondaryStorage(kv)!
        await s.get(key)
        data.set(key, list(['s0', later], ['a', later + 60_000]))
        const put = vi.spyOn(kv, 'put').mockRejectedValueOnce(tooMany())
        const done = s.set(key, list(['s0', later], ['b', later]), 600)
        await vi.runAllTimersAsync()
        await done
        const ttl = (put.mock.calls[1][2] as { expirationTtl: number }).expirationTtl
        expect(ttl).toBeGreaterThanOrEqual((later + 60_000 - Date.now()) / 1000)
        expect(ttl).toBeLessThan((later + 61_000 - Date.now()) / 1000)
      })

      it('drops expired sessions from the latest list', async () => {
        const key = 'active-sessions-u1'
        const data = await race(key, list(['s0', later]), list(['s0', later], ['old', Date.now() - 1]), (s) => s!.set(key, list(['s0', later], ['b', later]), 600))
        expect(tokens(data.get(key)).sort()).toEqual(['b', 's0'])
      })

      it('skips entries in the latest list that are not sessions', async () => {
        const key = 'active-sessions-u1'
        const theirs = JSON.stringify([null, 7, { token: 'a' }, { token: 'b', expiresAt: later }])
        const data = await race(key, list(['s0', later]), theirs, (s) => s!.set(key, list(['s0', later], ['c', later]), 600))
        expect(tokens(data.get(key)).sort()).toEqual(['b', 'c'])
      })
    })

    it('does not retry other errors', async () => {
      const { kv } = fakeKv()
      const put = vi.spyOn(kv, 'put').mockRejectedValue(new Error('KV PUT failed: 500 Internal Server Error'))
      await expect(createSecondaryStorage(kv)!.set(LIST, 'v')).rejects.toThrow(/500/)
      expect(put).toHaveBeenCalledTimes(1)
    })
  })
})

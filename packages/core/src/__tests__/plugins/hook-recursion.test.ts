/**
 * Recursion-guard tests for HookSystemImpl.
 *
 * The guard is scoped to the async execution chain (AsyncLocalStorage), not a
 * shared instance Set: concurrent executions of the same hook — e.g. two
 * requests in one Worker isolate — must both run their handlers, while a
 * handler re-triggering its own hook in the same call chain is still
 * short-circuited.
 */
import { describe, it, expect } from 'vitest'
import { HookSystemImpl } from '../../plugins/hook-system'

describe('HookSystem recursion guard (async-execution-scoped)', () => {
  it('runs the hook on separate sequential executions', async () => {
    const hs = new HookSystemImpl()
    let calls = 0
    hs.register('content:before:create', async (d: any) => { calls++; return d })
    await hs.execute('content:before:create', {})
    await hs.execute('content:before:create', {})
    expect(calls).toBe(2)
  })

  it('runs the hook for CONCURRENT executions (the old shared-Set guard blocked these)', async () => {
    const hs = new HookSystemImpl()
    let calls = 0
    hs.register('content:before:create', async (d: any) => {
      await new Promise((r) => setTimeout(r, 5))
      calls++
      return d
    })
    await Promise.all([
      hs.execute('content:before:create', {}),
      hs.execute('content:before:create', {}),
      hs.execute('content:before:create', {}),
    ])
    expect(calls).toBe(3)
  })

  it('keeps each concurrent execution\'s mutation independent', async () => {
    const hs = new HookSystemImpl()
    hs.register('content:before:create', async (d: { n: number }) => {
      await new Promise((r) => setTimeout(r, 1))
      return { n: d.n + 1 }
    })
    const out = await Promise.all([
      hs.execute('content:before:create', { n: 1 }),
      hs.execute('content:before:create', { n: 10 }),
    ])
    expect(out.map((o: any) => o.n).sort((a: number, b: number) => a - b)).toEqual([2, 11])
  })

  it('still detects TRUE re-entrancy (a handler re-triggering its own hook)', async () => {
    const hs = new HookSystemImpl()
    let depth = 0
    hs.register('content:before:create', async (d: any) => {
      depth++
      if (depth < 5) await hs.execute('content:before:create', d) // would recurse if unguarded
      return d
    })
    await hs.execute('content:before:create', {})
    expect(depth).toBe(1) // the nested same-hook call short-circuited
  })

  it('lets a handler trigger a DIFFERENT hook, and re-run its own hook afterwards', async () => {
    const hs = new HookSystemImpl()
    const seen: string[] = []
    hs.register('content:after:create', async (d: any) => { seen.push('after'); return d })
    hs.register('content:before:create', async (d: any) => {
      seen.push('before')
      await hs.execute('content:after:create', d)
      return d
    })
    await hs.execute('content:before:create', {})
    // A fresh top-level execution of the same hook is not wedged by the first.
    await hs.execute('content:before:create', {})
    expect(seen).toEqual(['before', 'after', 'before', 'after'])
  })

  it('does not suppress a nested execution on a DIFFERENT hook system', async () => {
    const a = new HookSystemImpl()
    const b = new HookSystemImpl()
    const seen: string[] = []
    b.register('content:before:create', async (d: any) => { seen.push('b'); return d })
    a.register('content:before:create', async (d: any) => {
      seen.push('a')
      await b.execute('content:before:create', d) // independent bus: must run
      return d
    })
    await a.execute('content:before:create', {})
    expect(seen).toEqual(['a', 'b'])
  })

  it('lets a handler schedule a delayed dispatch of the same hook after it finishes', async () => {
    const hs = new HookSystemImpl()
    let calls = 0
    let delayed: Promise<unknown> | undefined
    hs.register('content:after:create', async (d: any) => {
      calls++
      if (calls === 1) {
        // Inherits the ALS context of the first execution, but runs after it
        // settles — a retry/follow-up, not recursion.
        delayed = new Promise((resolve) => setTimeout(() => resolve(hs.execute('content:after:create', d)), 5))
      }
      return d
    })
    await hs.execute('content:after:create', {})
    await delayed
    expect(calls).toBe(2)
  })

  it('repeated delayed dispatches inheriting the ALS context all run', async () => {
    // Each dispatch is scheduled from inside the previous handler, so it
    // inherits that execution's ALS set. Completed entries are deleted from
    // the set (and pruned on copy), so the chain neither suppresses itself
    // as recursion nor accumulates stale guard entries.
    const hs = new HookSystemImpl()
    let calls = 0
    let finish!: () => void
    const finished = new Promise<void>((resolve) => { finish = resolve })
    hs.register('content:after:create', async (d: any) => {
      calls++
      if (calls < 25) {
        setTimeout(() => { void hs.execute('content:after:create', d) }, 0)
      } else {
        finish()
      }
      return d
    })
    await hs.execute('content:after:create', {})
    await finished
    expect(calls).toBe(25)
  })
})

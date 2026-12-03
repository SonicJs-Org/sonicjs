// Runs scenarios one at a time and streams live updates to the UI.
import { evaluate } from './evaluate'
import { TEST_TIMEOUT_MS } from './budgets'
import type { TestContext, TestDef, TestResult } from './types'

export type OnUpdate = (id: string, result: TestResult) => void

class Timeout extends Error {}

/** Run one scenario. Never throws; every outcome is reported via onUpdate. */
export async function runTest(
  def: TestDef,
  onUpdate: OnUpdate,
  parentSignal: AbortSignal,
  opts: { mock: boolean },
): Promise<TestResult> {
  const startedAt = performance.now()
  let r: TestResult = {
    status: 'running',
    value: null,
    samples: [],
    assertions: [],
    urls: [],
    startedAt: Date.now(),
  }
  const push = (patch: Partial<TestResult>) => {
    r = { ...r, ...patch }
    onUpdate(def.id, r)
  }
  push({})

  if (opts.mock && !def.mockSupported) {
    push({ status: 'skipped', reason: 'needs a live backend (mock data mode)', durationMs: 0 })
    return r
  }

  // Per-test controller: aborted by Stop (parent) or by the hard timeout.
  const ctrl = new AbortController()
  const onParentAbort = () => ctrl.abort(parentSignal.reason)
  parentSignal.addEventListener('abort', onParentAbort)
  const timer = setTimeout(() => ctrl.abort(new Timeout()), TEST_TIMEOUT_MS)

  const ctx: TestContext = {
    signal: ctrl.signal,
    mock: opts.mock,
    sample: (s) => push({ samples: [...r.samples, s] }),
    assert: (label, ok, detail) => {
      push({ assertions: [...r.assertions, { label, ok, detail }] })
      return ok
    },
    progress: (text) => push({ progress: text }),
    url: (u) => {
      if (!r.urls.includes(u)) push({ urls: [...r.urls, u] })
    },
  }

  try {
    const out = await def.run(ctx)
    const verdict = evaluate(def.budget, out.value, r.assertions, opts)
    push({
      status: verdict.status,
      reason: verdict.reason,
      value: out.value,
      note: out.note,
      progress: undefined,
    })
  } catch (err) {
    const durationMs = Math.round(performance.now() - startedAt)
    if (parentSignal.aborted) {
      push({ status: 'stopped', reason: 'stopped by user', progress: undefined, durationMs })
    } else if (ctrl.signal.reason instanceof Timeout) {
      push({ status: 'fail', reason: `timeout: exceeded ${TEST_TIMEOUT_MS / 1000}s`, progress: undefined, durationMs })
    } else {
      const msg = err instanceof Error ? err.message : String(err)
      // fetch() rejects with a bare TypeError for both network failures and CORS blocks.
      const reason =
        err instanceof TypeError && /fetch|network|load failed/i.test(msg)
          ? `network/CORS: request blocked or unreachable — is ${location.origin} in the backend's CORS_ORIGINS?`
          : `error: ${msg}`
      push({ status: 'fail', reason, progress: undefined, durationMs })
    }
    return r
  } finally {
    clearTimeout(timer)
    parentSignal.removeEventListener('abort', onParentAbort)
  }

  push({ durationMs: Math.round(performance.now() - startedAt) })
  return r
}

/** Run scenarios sequentially so they don't skew each other's timings. */
export async function runAll(
  defs: TestDef[],
  onUpdate: OnUpdate,
  signal: AbortSignal,
  opts: { mock: boolean },
): Promise<void> {
  for (const def of defs) {
    if (signal.aborted) {
      onUpdate(def.id, {
        status: 'stopped',
        value: null,
        reason: 'stopped by user',
        samples: [],
        assertions: [],
        urls: [],
      })
      continue
    }
    await runTest(def, onUpdate, signal, opts)
  }
}

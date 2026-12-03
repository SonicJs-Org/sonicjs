import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { SONIC_URL, useMock } from '../lib/client'
import { PAYLOAD_BASE } from '../lib/payload-client'
import { runAll, runTest } from '../tests/runner'
import { GROUPS, SCENARIOS } from '../tests/scenarios'
import { emptyResult, type TestResult } from '../tests/types'
import { TestRow } from './TestRow'

type Results = Record<string, TestResult>

const initialResults = (): Results => Object.fromEntries(SCENARIOS.map((d) => [d.id, emptyResult()]))

export function TestsPage() {
  const [results, setResults] = useState<Results>(initialResults)
  const [running, setRunning] = useState<null | 'all' | string>(null)
  const [expanded, setExpanded] = useState<Set<string>>(new Set())
  const [runStart, setRunStart] = useState<number | null>(null)
  const [runEnd, setRunEnd] = useState<number | null>(null)
  const abortRef = useRef<AbortController | null>(null)
  const [, tick] = useState(0)

  // Abort anything in flight when leaving the page.
  useEffect(() => () => abortRef.current?.abort(), [])

  // Tick the elapsed timer while running.
  useEffect(() => {
    if (!running) return
    const t = setInterval(() => tick((n) => n + 1), 100)
    return () => clearInterval(t)
  }, [running])

  const onUpdate = useCallback((id: string, r: TestResult) => {
    setResults((prev) => ({ ...prev, [id]: r }))
    if (r.status === 'fail') setExpanded((prev) => (prev.has(id) ? prev : new Set(prev).add(id)))
  }, [])

  const start = async (which: 'all' | string) => {
    const ctrl = new AbortController()
    abortRef.current = ctrl
    setRunning(which)
    setRunStart(performance.now())
    setRunEnd(null)
    try {
      if (which === 'all') {
        setResults(initialResults())
        setExpanded(new Set())
        await runAll(SCENARIOS, onUpdate, ctrl.signal, { mock: useMock })
      } else {
        const def = SCENARIOS.find((d) => d.id === which)!
        setExpanded((prev) => {
          const next = new Set(prev)
          next.delete(which)
          return next
        })
        await runTest(def, onUpdate, ctrl.signal, { mock: useMock })
      }
    } finally {
      if (abortRef.current === ctrl) abortRef.current = null
      setRunning(null)
      setRunEnd(performance.now())
    }
  }

  const stop = () => abortRef.current?.abort(new DOMException('stopped', 'AbortError'))

  const reset = () => {
    setResults(initialResults())
    setExpanded(new Set())
    setRunStart(null)
    setRunEnd(null)
  }

  const toggle = (id: string) =>
    setExpanded((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })

  const summary = useMemo(() => {
    const all = Object.values(results)
    const count = (s: TestResult['status']) => all.filter((r) => r.status === s).length
    const done = all.filter((r) => !['idle', 'running'].includes(r.status)).length
    return {
      pass: count('pass'),
      fail: count('fail'),
      skipped: count('skipped'),
      stopped: count('stopped'),
      done,
      total: all.length,
    }
  }, [results])

  const elapsed = runStart === null ? null : ((runEnd ?? performance.now()) - runStart) / 1000

  return (
    <main className="px-4 sm:px-6 lg:px-8 py-6 max-w-6xl" data-testid="tests-page">
      <div className="mb-5">
        <h2 className="text-lg font-semibold text-white">Data-source tests</h2>
        <p className="text-sm text-slate-400 mt-1">
          Live checks against the real backends. Each test compares an expected time budget with the measured
          time and verifies the data is correct. Tests run one at a time so they don't slow each other down.
        </p>
        <p className="text-xs text-slate-600 mt-2 font-mono break-all">
          SonicJS → {SONIC_URL} · Payload → {PAYLOAD_BASE.startsWith('/') ? `${PAYLOAD_BASE} (dev proxy)` : PAYLOAD_BASE}
        </p>
        {useMock && (
          <div className="mt-3 text-xs text-yellow-300/90 bg-yellow-500/10 border border-yellow-500/20 rounded-lg px-3 py-2">
            Mock data mode (VITE_CMS_URL is unset) — timings are synthetic and not enforced; tests that need a live
            backend are skipped.
          </div>
        )}
      </div>

      {/* Toolbar */}
      <div className="sticky top-[57px] z-[5] -mx-4 sm:-mx-6 lg:-mx-8 px-4 sm:px-6 lg:px-8 py-3 mb-5 bg-slate-950/90 backdrop-blur-sm border-y border-white/5">
        <div className="flex flex-wrap items-center gap-3">
          {running ? (
            <button
              onClick={stop}
              className="text-xs font-semibold px-3 py-1.5 rounded-lg border border-red-500/40 bg-red-500/10 text-red-300 hover:bg-red-500/20 transition-colors"
            >
              ■ Stop
            </button>
          ) : (
            <button
              onClick={() => start('all')}
              data-testid="run-all"
              className="text-xs font-semibold px-3 py-1.5 rounded-lg border border-emerald-500/40 bg-emerald-400/10 text-emerald-300 hover:bg-emerald-400/20 transition-colors"
            >
              ▶ Run all
            </button>
          )}
          <button
            onClick={reset}
            disabled={!!running}
            className="text-xs font-medium px-3 py-1.5 rounded-lg border border-white/10 text-slate-400 hover:text-white hover:border-white/20 transition-colors disabled:opacity-30"
          >
            Reset
          </button>

          <div className="flex items-center gap-3 text-xs font-mono ml-auto" data-testid="tests-summary">
            <span className="text-emerald-400">✓ {summary.pass}</span>
            <span className="text-red-400">✗ {summary.fail}</span>
            {summary.skipped > 0 && <span className="text-slate-500">⊘ {summary.skipped}</span>}
            {summary.stopped > 0 && <span className="text-yellow-500/80">■ {summary.stopped}</span>}
            <span className="text-slate-500">
              {summary.done}/{summary.total}
            </span>
            {elapsed !== null && <span className="text-slate-600">{elapsed.toFixed(1)}s</span>}
          </div>
        </div>
        <div className="mt-2.5 h-1 bg-slate-800 rounded-full overflow-hidden">
          <div
            className={`h-full transition-all duration-300 ${summary.fail ? 'bg-red-400' : 'bg-emerald-400'}`}
            style={{ width: `${(summary.done / summary.total) * 100}%` }}
          />
        </div>
      </div>

      {/* Groups */}
      <div className="space-y-6">
        {GROUPS.map((g) => {
          const defs = SCENARIOS.filter((d) => d.group === g.id)
          const failed = defs.filter((d) => results[d.id].status === 'fail').length
          const passed = defs.filter((d) => results[d.id].status === 'pass').length
          return (
            <section key={g.id}>
              <div className="flex items-baseline gap-3 mb-2 px-1">
                <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                  {g.title} <span className="text-slate-600">({defs.length})</span>
                </h3>
                <span className="text-xs text-slate-600 hidden sm:inline">{g.blurb}</span>
                {(passed > 0 || failed > 0) && (
                  <span className="ml-auto text-xs font-mono">
                    <span className="text-emerald-400/80">{passed}✓</span>
                    {failed > 0 && <span className="text-red-400/80 ml-2">{failed}✗</span>}
                  </span>
                )}
              </div>
              <div className="bg-slate-900 border border-white/10 rounded-xl overflow-hidden">
                {defs.map((def) => (
                  <TestRow
                    key={def.id}
                    def={def}
                    result={results[def.id]}
                    expanded={expanded.has(def.id)}
                    disabled={!!running}
                    mock={useMock}
                    onToggle={() => toggle(def.id)}
                    onRun={() => start(def.id)}
                  />
                ))}
              </div>
            </section>
          )
        })}
      </div>
    </main>
  )
}

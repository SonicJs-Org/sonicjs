import { useEffect, useState } from 'react'
import { budgetFraction, describeBudget, formatValue } from '../tests/evaluate'
import type { TestDef, TestResult, TestStatus } from '../tests/types'

// ── Small pieces ─────────────────────────────────────────────────────────────

export function StatusIcon({ status }: { status: TestStatus }) {
  switch (status) {
    case 'running':
      return <span className="block w-4 h-4 rounded-full border-2 border-emerald-400/30 border-t-emerald-400 animate-spin" aria-label="running" />
    case 'pass':
      return <span className="w-5 h-5 rounded-full bg-emerald-500/15 text-emerald-400 text-xs font-bold flex items-center justify-center" aria-label="pass">✓</span>
    case 'fail':
      return <span className="w-5 h-5 rounded-full bg-red-500/15 text-red-400 text-xs font-bold flex items-center justify-center" aria-label="fail">✗</span>
    case 'skipped':
      return <span className="w-5 h-5 rounded-full bg-slate-700/40 text-slate-500 text-xs flex items-center justify-center" aria-label="skipped">⊘</span>
    case 'stopped':
      return <span className="w-5 h-5 rounded-full bg-yellow-500/10 text-yellow-500/80 text-[10px] flex items-center justify-center" aria-label="stopped">■</span>
    default:
      return <span className="w-5 h-5 rounded-full border border-white/15" aria-label="not run" />
  }
}

const TARGET_STYLE: Record<TestDef['target'], { label: string; cls: string }> = {
  sonic: { label: 'SonicJS', cls: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' },
  payload: { label: 'Payload', cls: 'bg-orange-500/10 text-orange-400 border-orange-500/20' },
  both: { label: 'Both', cls: 'bg-sky-500/10 text-sky-300 border-sky-500/20' },
}

export function TargetBadge({ target }: { target: TestDef['target'] }) {
  const t = TARGET_STYLE[target]
  return <span className={`text-[10px] font-semibold uppercase tracking-wider px-1.5 py-0.5 rounded border ${t.cls}`}>{t.label}</span>
}

/** Actual vs budget. The tick marks the budget; red overflow past it. */
export function BudgetBar({ def, result }: { def: TestDef; result: TestResult }) {
  const frac = budgetFraction(def.budget, result.value)
  if (frac === null) return <div className="h-1.5 w-full bg-slate-800/60 rounded-full" />
  // Budget tick sits at 2/3 of the track so overflow up to 1.5× is visible.
  const SCALE = 1.5
  const width = Math.min(frac / SCALE, 1) * 100
  const over = frac > 1
  return (
    <div className="relative h-1.5 w-full bg-slate-800 rounded-full overflow-hidden" title={`${Math.round(frac * 100)}% of budget`}>
      <div
        className={`h-full rounded-full transition-all duration-500 ease-out ${over ? 'bg-red-400' : 'bg-emerald-400'}`}
        style={{ width: `${Math.max(width, 2)}%` }}
      />
      <div className="absolute top-0 bottom-0 w-px bg-white/60" style={{ left: `${(1 / SCALE) * 100}%` }} />
    </div>
  )
}

function useTicker(active: boolean) {
  const [, set] = useState(0)
  useEffect(() => {
    if (!active) return
    const t = setInterval(() => set((n) => n + 1), 100)
    return () => clearInterval(t)
  }, [active])
}

function ActualCell({ def, result }: { def: TestDef; result: TestResult }) {
  useTicker(result.status === 'running')
  if (result.status === 'running') {
    const last = result.samples[result.samples.length - 1]
    const elapsed = result.startedAt ? Date.now() - result.startedAt : 0
    return (
      <span className="font-mono text-xs text-slate-300">
        {result.progress ?? 'running'}
        {last ? ` · ${last.ms}ms` : ''}
        <span className="text-slate-600"> · {(elapsed / 1000).toFixed(1)}s</span>
      </span>
    )
  }
  if (result.status === 'idle') return <span className="font-mono text-xs text-slate-600">—</span>
  if (result.status === 'skipped' || result.status === 'stopped')
    return <span className="text-xs text-slate-500">{result.status}</span>
  const color = result.status === 'pass' ? 'text-emerald-400' : 'text-red-400'
  return <span className={`font-mono text-sm font-semibold ${color}`}>{formatValue(def.budget, result.value)}</span>
}

// ── Row ──────────────────────────────────────────────────────────────────────

interface TestRowProps {
  def: TestDef
  result: TestResult
  expanded: boolean
  disabled: boolean
  mock: boolean
  onToggle: () => void
  onRun: () => void
}

export function TestRow({ def, result, expanded, disabled, mock, onToggle, onRun }: TestRowProps) {
  const lastSource = [...result.samples].reverse().find((s) => s.cacheSource)?.cacheSource
  const hasDetails = result.status !== 'idle'

  return (
    <div
      data-testid={`test-row-${def.id}`}
      data-status={result.status}
      className={`border-b border-white/5 last:border-b-0 ${result.status === 'running' ? 'bg-emerald-500/[0.03]' : ''}`}
    >
      <div className="flex flex-wrap md:flex-nowrap items-center gap-x-4 gap-y-2 px-4 py-3">
        {/* Status + name */}
        <button
          type="button"
          onClick={onToggle}
          disabled={!hasDetails}
          className="flex items-center gap-3 min-w-0 flex-1 text-left disabled:cursor-default"
        >
          <span className="w-5 flex-shrink-0 flex items-center justify-center"><StatusIcon status={result.status} /></span>
          <span className="min-w-0">
            <span className="flex items-center gap-2">
              <span className="text-[10px] font-mono text-slate-600">{def.id}</span>
              <span className="text-sm font-medium text-white truncate">{def.name}</span>
              <TargetBadge target={def.target} />
            </span>
            <span className="block text-xs text-slate-500 truncate">
              {result.status === 'fail' && result.reason ? <span className="text-red-400/90">{result.reason}</span> : def.description}
            </span>
          </span>
        </button>

        {/* Expected */}
        <div className="w-32 flex-shrink-0">
          <div className="text-[10px] uppercase tracking-wider text-slate-600">Expected</div>
          <div className="text-xs font-mono text-slate-300">{mock && def.budget.kind !== 'none' ? 'n/a (mock)' : describeBudget(def.budget)}</div>
        </div>

        {/* Actual + bar */}
        <div className="w-48 flex-shrink-0">
          <div className="flex items-baseline justify-between gap-2">
            <span className="text-[10px] uppercase tracking-wider text-slate-600">Actual</span>
            {lastSource && (
              <span className="text-[10px] text-emerald-500/70 bg-emerald-500/10 px-1.5 rounded-full">{lastSource}</span>
            )}
          </div>
          <div className="h-5 flex items-center"><ActualCell def={def} result={result} /></div>
          <BudgetBar def={def} result={result} />
        </div>

        {/* Run */}
        <button
          type="button"
          onClick={onRun}
          disabled={disabled}
          className="w-16 flex-shrink-0 text-xs font-medium px-2.5 py-1.5 rounded-lg border border-white/10 text-slate-300 hover:text-white hover:border-emerald-500/40 hover:bg-emerald-500/10 transition-colors disabled:opacity-30 disabled:hover:bg-transparent disabled:hover:border-white/10"
        >
          ▶ Run
        </button>
      </div>

      {/* Details */}
      {expanded && hasDetails && (
        <div className="px-4 pb-4 pl-12 grid gap-4 md:grid-cols-2 text-xs">
          <div>
            <div className="text-[10px] uppercase tracking-wider text-slate-600 mb-1.5">Checks</div>
            {result.assertions.length === 0 && <div className="text-slate-600">{result.reason ?? 'none yet'}</div>}
            <ul className="space-y-1">
              {result.assertions.map((a, i) => (
                <li key={i} className="flex gap-2">
                  <span className={a.ok ? 'text-emerald-400' : 'text-red-400'}>{a.ok ? '✓' : '✗'}</span>
                  <span className="text-slate-300">{a.label}</span>
                  {!a.ok && a.detail && <span className="text-red-400/80">— {a.detail}</span>}
                </li>
              ))}
            </ul>
            {result.note && <div className="mt-2 text-slate-500">{result.note}</div>}
            {result.durationMs !== undefined && <div className="mt-1 text-slate-600">Test took {(result.durationMs / 1000).toFixed(2)}s</div>}
          </div>

          <div>
            <div className="text-[10px] uppercase tracking-wider text-slate-600 mb-1.5">Requests</div>
            {result.samples.length > 0 && (
              <table className="w-full font-mono">
                <thead>
                  <tr className="text-slate-600 text-left">
                    <th className="font-normal pr-3">run</th>
                    <th className="font-normal pr-3 text-right">total</th>
                    <th className="font-normal pr-3 text-right">server</th>
                    <th className="font-normal pr-3">status</th>
                    <th className="font-normal">cache</th>
                  </tr>
                </thead>
                <tbody>
                  {result.samples.map((s, i) => (
                    <tr key={i} className="text-slate-300">
                      <td className="pr-3 text-slate-500">{s.label}</td>
                      <td className="pr-3 text-right">{s.ms}ms</td>
                      <td className="pr-3 text-right text-slate-500">{s.serverMs != null ? `${s.serverMs}ms` : '—'}</td>
                      <td className={`pr-3 ${s.status && s.status >= 400 ? 'text-yellow-400' : ''}`}>{s.status ?? '—'}</td>
                      <td className="text-slate-500">{[s.cacheStatus, s.cacheSource].filter(Boolean).join(' / ') || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            <ul className="mt-2 space-y-0.5">
              {result.urls.map((u) => (
                <li key={u} className="text-slate-600 break-all">{decodeURIComponent(u)}</li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </div>
  )
}

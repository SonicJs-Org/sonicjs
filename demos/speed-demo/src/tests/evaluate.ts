// Pure pass/fail logic for the Tests page — no I/O, no React.
import type { Assertion, Budget, Stat, TestStatus } from './types'

/** Reduce a list of ms values to a single statistic. Returns null for empty input. */
export function stat(values: number[], which: Stat): number | null {
  if (values.length === 0) return null
  const sorted = [...values].sort((a, b) => a - b)
  switch (which) {
    case 'single':
      return values[values.length - 1]
    case 'max':
      return sorted[sorted.length - 1]
    case 'median': {
      const mid = Math.floor(sorted.length / 2)
      return sorted.length % 2 ? sorted[mid] : Math.round((sorted[mid - 1] + sorted[mid]) / 2)
    }
    case 'p95': {
      // Linear interpolation (PERCENTILE.INC). Nearest-rank would make p95 == max
      // for N ≤ 20, letting a single outlier decide the result.
      const pos = 0.95 * (sorted.length - 1)
      const lo = Math.floor(pos)
      const hi = Math.ceil(pos)
      return Math.round(sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo))
    }
  }
}

export interface Verdict {
  status: Extract<TestStatus, 'pass' | 'fail'>
  reason?: string
}

/**
 * Decide PASS/FAIL. Assertions are checked first; timing second.
 * In mock mode timing is never enforced (mock latencies are synthetic).
 */
export function evaluate(
  budget: Budget,
  value: number | null,
  assertions: Assertion[],
  opts: { mock: boolean },
): Verdict {
  const failed = assertions.find((a) => !a.ok)
  if (failed) {
    return { status: 'fail', reason: `assertion: ${failed.label}${failed.detail ? ` — ${failed.detail}` : ''}` }
  }
  if (opts.mock || budget.kind === 'none') return { status: 'pass' }
  if (value === null) return { status: 'fail', reason: 'no measurement recorded' }

  if (budget.kind === 'max-ms' && value > budget.ms) {
    return { status: 'fail', reason: `timing: ${Math.round(value)}ms > ${budget.ms}ms (${budget.stat})` }
  }
  if (budget.kind === 'min-ratio' && value < budget.ratio) {
    return { status: 'fail', reason: `timing: ${value.toFixed(2)}× < ${budget.ratio}× (${budget.label})` }
  }
  return { status: 'pass' }
}

/** Human label for the "Expected" column. */
export function describeBudget(budget: Budget): string {
  switch (budget.kind) {
    case 'max-ms':
      return `≤ ${budget.ms}ms${budget.stat === 'single' ? '' : ` (${budget.stat})`}`
    case 'min-ratio':
      return `≥ ${budget.ratio}× faster`
    case 'none':
      return 'correctness only'
  }
}

/** Human label for a measured value under a given budget. */
export function formatValue(budget: Budget, value: number | null): string {
  if (value === null) return '—'
  return budget.kind === 'min-ratio' ? `${value.toFixed(2)}×` : `${Math.round(value)}ms`
}

/**
 * 0..1+ fill fraction for the budget bar (1 = exactly at budget).
 * For ratio budgets, higher is better, so the fraction is budget/actual.
 */
export function budgetFraction(budget: Budget, value: number | null): number | null {
  if (value === null || value <= 0) return null
  if (budget.kind === 'max-ms') return value / budget.ms
  if (budget.kind === 'min-ratio') return budget.ratio / value
  return null
}

// ── Tests page — shared types ─────────────────────────────────────────────────

export type TestStatus = 'idle' | 'running' | 'pass' | 'fail' | 'skipped' | 'stopped'

export type TestTarget = 'sonic' | 'payload' | 'both'

export type GroupId = 'connectivity' | 'caching' | 'query' | 'payload' | 'h2h'

/** Statistic reduced from a test's measured samples. */
export type Stat = 'single' | 'median' | 'p95' | 'max'

/**
 * What "fast enough" means for a test.
 * - max-ms:    the chosen statistic must be ≤ ms
 * - min-ratio: the computed ratio (e.g. payload/sonic) must be ≥ ratio
 * - none:      functional assertions only; timing is informational
 */
export type Budget =
  | { kind: 'max-ms'; stat: Stat; ms: number }
  | { kind: 'min-ratio'; ratio: number; label: string }
  | { kind: 'none' }

export interface Assertion {
  label: string
  ok: boolean
  detail?: string
}

/** One measured request (or one round, for head-to-head tests). */
export interface Sample {
  label: string
  ms: number
  serverMs?: number | null
  status?: number
  cacheStatus?: string | null
  cacheSource?: string | null
  url?: string
}

/** Handed to every scenario's run(). */
export interface TestContext {
  signal: AbortSignal
  mock: boolean
  /** Record a measured sample (pushes a live update). */
  sample(s: Sample): void
  /** Record an assertion; returns `ok` so callers can short-circuit. */
  assert(label: string, ok: boolean, detail?: string): boolean
  /** Live progress text, e.g. "3/5". */
  progress(text: string): void
  /** Remember a URL that was hit, for the details panel. */
  url(u: string): void
}

/** What a scenario's run() returns: the metric compared against the budget. */
export interface RunOutcome {
  /** ms for max-ms budgets, ratio for min-ratio budgets, null when unavailable. */
  value: number | null
  /** Optional free-text note shown in the details panel. */
  note?: string
}

export interface TestDef {
  id: string
  group: GroupId
  name: string
  description: string
  target: TestTarget
  budget: Budget
  /** Whether the scenario can run against the local mock fetch. */
  mockSupported: boolean
  run(ctx: TestContext): Promise<RunOutcome>
}

export interface TestResult {
  status: TestStatus
  value: number | null
  reason?: string
  note?: string
  progress?: string
  samples: Sample[]
  assertions: Assertion[]
  urls: string[]
  startedAt?: number
  durationMs?: number
}

export const emptyResult = (): TestResult => ({
  status: 'idle',
  value: null,
  samples: [],
  assertions: [],
  urls: [],
})

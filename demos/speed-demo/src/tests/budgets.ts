/**
 * Timing budgets for every scenario on the Tests page — tune here.
 *
 * Starting values are ~2× the typical latency measured from a US West client
 * on 2026-12-03 (warm KV hit 60–170ms, cold D1 read ~0.9s, Payload 1.3–1.7s).
 * Warm/ratio budgets were loosened after the first production runs: browser
 * round-trips through the public site add 100–300ms over curl, and cold-isolate
 * starts (~4s, see B4) land in medians often enough to flap a 250ms budget.
 * Warm tests use the median (or p95) of several runs so one slow request
 * does not flip the result.
 */
import type { Budget } from './types'

export const ITERATIONS = {
  /** Measured runs for warm-cache tests (after 1 unmeasured warm-up). */
  warm: 5,
  /** Sequential reads for the outlier / consistency test. */
  consistency: 10,
  /** Parallel rounds for the SonicJS vs Payload race. */
  race: 5,
  /** Parallel requests for the burst test. */
  burst: 10,
} as const

/** Hard per-test timeout. */
export const TEST_TIMEOUT_MS = 15_000

/** Outlier ceiling: no single warm read may exceed this. */
export const OUTLIER_MAX_MS = 2000

export const BUDGETS = {
  // A. Connectivity
  health:        { kind: 'max-ms', stat: 'single', ms: 500 },
  payloadUp:     { kind: 'max-ms', stat: 'single', ms: 2000 },
  corsHeaders:   { kind: 'max-ms', stat: 'single', ms: 1000 },
  // B. Caching
  coldRead:      { kind: 'max-ms', stat: 'single', ms: 1500 },
  warmRead:      { kind: 'max-ms', stat: 'median', ms: 400 },
  cacheKey:      { kind: 'max-ms', stat: 'single', ms: 250 },
  consistency:   { kind: 'max-ms', stat: 'p95', ms: 500 },
  cacheSpeedup:  { kind: 'min-ratio', ratio: 1.5, label: 'cold ÷ warm' },
  // C. Query correctness
  sdkList:       { kind: 'max-ms', stat: 'median', ms: 450 },
  deepPage:      { kind: 'max-ms', stat: 'single', ms: 1500 },
  filter:        { kind: 'max-ms', stat: 'single', ms: 1000 },
  sort:          { kind: 'max-ms', stat: 'single', ms: 1000 },
  empty:         { kind: 'max-ms', stat: 'single', ms: 1000 },
  single:        { kind: 'max-ms', stat: 'single', ms: 500 },
  notFound:      { kind: 'max-ms', stat: 'single', ms: 500 },
  schema:        { kind: 'none' },
  // D. Payload + parity
  payloadList:   { kind: 'max-ms', stat: 'single', ms: 2500 },
  payloadFilter: { kind: 'max-ms', stat: 'single', ms: 2500 },
  parity:        { kind: 'none' },
  // E. Head-to-head & load
  race:          { kind: 'min-ratio', ratio: 1.5, label: 'Payload ÷ SonicJS' },
  burst:         { kind: 'max-ms', stat: 'max', ms: 1500 },
} satisfies Record<string, Budget>

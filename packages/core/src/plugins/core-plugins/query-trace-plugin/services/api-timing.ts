/**
 * Opt-in Server-Timing for public `/api/*` requests — cold-start diagnostics.
 *
 * Enabled per deployment with the `API_SERVER_TIMING = "true"` wrangler var. This is deliberately
 * an env var rather than a plugin setting: the plugin's on/off state lives in D1, so reading it
 * would add a D1 round trip to every cold isolate — the exact latency this exists to measure.
 * When the var is unset the only per-request cost is one string comparison.
 *
 * Scope: GET/HEAD `/api/*` are traced. Timing response headers go only to anonymous requests (no
 * cookie, Authorization or X-API-Key), which use the fixed `*` CORS origin, so
 * `Timing-Allow-Origin: *` exposes nothing a cross-origin caller couldn't already read. Credentialed
 * reads are traced and logged server-side only; writes are never traced.
 *
 * Output:
 *  - `Server-Timing` header with aggregates only (no SQL, no keys): isolate cold/warm, total,
 *    self-time per middleware span with its D1/KV op counts, D1/KV totals, the `cf-ray` of the
 *    request that produced it (a replay from an edge cache shows a different ray than the response's
 *    own `cf-ray` header), and a `dropped` count if the per-request entry cap was hit.
 *  - On a cold isolate (or a slow request) one `console.log` with the slowest individual ops
 *    (redacted SQL / KV keys, redacted errors, caller) and a redacted route path, so
 *    `wrangler tail` shows exactly which awaits cost time.
 *
 * Caveat: "cold" means the isolate's first HTTP request. A cron-first isolate (scheduled handler)
 * does its boot work outside this middleware, so its first HTTP request is labelled cold too.
 * Leave this off on deployments with an edge-cache rule over `/api/*`.
 */
import type { RequestTrace, TraceEntry } from '../../../../utils/request-trace'
import { redactErrorMessage } from '../../../../utils/request-trace/sql-fingerprint'

/** Requests slower than this are logged in detail even on a warm isolate. */
export const API_TIMING_SLOW_LOG_MS = 1000
/** How many of the slowest ops to include in the log line. */
export const API_TIMING_LOG_TOP = 15

/** True when this deployment opted in via the `API_SERVER_TIMING = "true"` wrangler var. */
export function isApiServerTimingEnabled(env: unknown): boolean {
  return (env as Record<string, unknown> | undefined)?.API_SERVER_TIMING === 'true'
}

/** Only public reads are traced — see the module comment for why. */
export function isApiTimingRequest(method: string, path: string): boolean {
  return (method === 'GET' || method === 'HEAD') && path.startsWith('/api/')
}

// ── Per-isolate request counter ───────────────────────────────────────────────
// Module state lives for the isolate's lifetime, so request #1 is the cold start. The middleware
// counts EVERY request (not just traced ones) so an /admin or /health request that warmed the
// isolate first is not followed by a mislabelled "cold" API request.
// (Date.now() is not used at module scope: Workers freeze the clock during global evaluation.)
let isolateRequests = 0
let isolateFirstRequestAt = 0

export interface IsolateInfo {
  cold: boolean
  /** 1-based request number on this isolate. */
  n: number
  /** ms since this isolate served its first request. */
  ageMs: number
}

/** Count a request against this isolate; the first one is the cold start. */
export function markIsolateRequest(now: number = Date.now()): IsolateInfo {
  isolateRequests++
  if (isolateRequests === 1) isolateFirstRequestAt = now
  return { cold: isolateRequests === 1, n: isolateRequests, ageMs: now - isolateFirstRequestAt }
}

/** Test hook. */
export function resetIsolateStatsForTests(): void {
  isolateRequests = 0
  isolateFirstRequestAt = 0
}

// ── Aggregation ───────────────────────────────────────────────────────────────

const r1 = (n: number) => Math.round(n * 10) / 10
/** Server-Timing metric names are tokens; keep them boring. */
const token = (s: string) => s.replace(/[^A-Za-z0-9_-]/g, '_')

interface OpTotals {
  d1: number
  d1Ms: number
  kv: number
  kvMs: number
}

/** Top-level ops only: batch members are already inside their parent's duration. */
const topLevel = (e: TraceEntry) => e.kind !== 'cache' && e.parentSeq === undefined

function totalsFor(entries: TraceEntry[]): OpTotals {
  const t: OpTotals = { d1: 0, d1Ms: 0, kv: 0, kvMs: 0 }
  for (const e of entries.filter(topLevel)) {
    if (e.kind === 'd1') {
      t.d1++
      t.d1Ms += e.durationMs
    } else if (e.kind === 'kv') {
      t.kv++
      t.kvMs += e.durationMs
    }
  }
  return t
}

export interface ApiTimingSpan {
  name: string
  selfMs: number
  ops: OpTotals
}

export interface ApiTimingSummary {
  isolate: IsolateInfo
  totalMs: number
  /** Ops not recorded because the per-request entry cap was reached (totals are partial if > 0). */
  dropped: number
  /** cf-ray of the request that produced this timing, if known. */
  ray?: string
  /** Middleware spans in first-seen order, merged by name, plus a trailing `handler` span. */
  spans: ApiTimingSpan[]
  ops: OpTotals
}

/** Fold a finished trace into per-span self time + D1/KV op totals (remainder → `handler`). */
export function summarizeApiTrace(
  trace: RequestTrace,
  isolate: IsolateInfo,
  totalMs: number = trace.now(),
  ray?: string
): ApiTimingSummary {
  // Spans are recorded on completion (nested ones first); order them by start time instead.
  const bySpan = new Map<string, ApiTimingSpan & { startMs: number }>()
  for (const s of trace.spans) {
    const cur = bySpan.get(s.name)
    if (cur) {
      cur.selfMs += s.selfMs
      cur.startMs = Math.min(cur.startMs, s.startMs)
    } else {
      bySpan.set(s.name, {
        name: s.name,
        startMs: s.startMs,
        selfMs: s.selfMs,
        ops: totalsFor(trace.entries.filter((e) => e.span === s.name)),
      })
    }
  }
  const spanSelf = [...bySpan.values()].reduce((a, s) => a + s.selfMs, 0)
  const spans: ApiTimingSpan[] = [...bySpan.values()]
    .sort((a, b) => a.startMs - b.startMs)
    .map(({ name, selfMs, ops }) => ({ name, selfMs, ops }))
  spans.push({
    name: 'handler',
    selfMs: Math.max(0, totalMs - spanSelf),
    ops: totalsFor(trace.entries.filter((e) => !bySpan.has(e.span))),
  })
  return {
    isolate,
    totalMs,
    dropped: trace.dropped,
    ray,
    spans: spans.map((s) => ({ ...s, selfMs: r1(s.selfMs) })),
    ops: totalsFor(trace.entries),
  }
}

const opsDesc = (o: OpTotals) =>
  [o.d1 ? `d1 ${o.d1}/${Math.round(o.d1Ms)}ms` : '', o.kv ? `kv ${o.kv}/${Math.round(o.kvMs)}ms` : '']
    .filter(Boolean)
    .join(' ')

/** `Server-Timing` header value. Aggregates only — never SQL text, keys or values. */
export function apiServerTimingValue(s: ApiTimingSummary): string {
  const parts = [
    `isolate;desc="${s.isolate.cold ? 'cold' : `warm #${s.isolate.n} age ${Math.round(s.isolate.ageMs / 1000)}s`}"`,
    `total;dur=${r1(s.totalMs)}`,
  ]
  for (const sp of s.spans) {
    // Skip zero-cost spans to keep the header short.
    if (sp.selfMs < 1 && !sp.ops.d1 && !sp.ops.kv) continue
    const d = opsDesc(sp.ops)
    parts.push(`${token(sp.name)};dur=${sp.selfMs}${d ? `;desc="${d}"` : ''}`)
  }
  parts.push(`d1;dur=${r1(s.ops.d1Ms)};desc="${s.ops.d1} q"`)
  parts.push(`kv;dur=${r1(s.ops.kvMs)};desc="${s.ops.kv} ops"`)
  if (s.dropped > 0) parts.push(`dropped;desc="${s.dropped} ops not recorded; totals partial"`)
  // cf-ray is [0-9a-f]+-[A-Z]+; anything else is dropped rather than quoted into the header.
  if (s.ray && /^[0-9a-f]{8,32}(-[A-Z]{3,4})?$/.test(s.ray)) parts.push(`ray;desc="${s.ray}"`)
  return parts.join(', ')
}

/**
 * Route shape for logs: keep `/api/<collection>` (or `/api/<resource>`), replace deeper segments
 * with `:param` so ids, slugs or emails in the path never reach Worker logs.
 */
export function redactApiPath(path: string): string {
  const parts = path.split('/')
  return parts
    .map((seg, i) => {
      if (i <= 1 || seg === '') return seg
      // Keep only route-name-shaped resource segments (`employees`, `media`, `content-types`);
      // anything else (emails, ids, tokens, encoded input) is user-supplied and never logged.
      if (i === 2 && RESOURCE_SEGMENT.test(seg)) return seg
      return ':param'
    })
    .join('/')
}

/** A static route name: letters plus `-`/`_`, no digits, dots, `@` or `%`, at most 48 chars. */
const RESOURCE_SEGMENT = /^[a-z][a-z_-]{0,47}$/i

/**
 * True when the request carries caller credentials (session cookie, bearer token or API key).
 * Such requests are still traced and logged server-side, but never get timing response headers:
 * the response may be per-user, and `Timing-Allow-Origin: *` is only justified for anonymous reads.
 */
export function isCredentialedRequest(header: (name: string) => string | undefined | null): boolean {
  return Boolean(header('cookie') || header('authorization') || header('x-api-key'))
}

/**
 * Error text that is safe for Worker logs. D1 errors are SQL-shaped, so the SQL redactor applies.
 * KV errors are recorded verbatim by the KV proxy and can carry keys or tokens the SQL redactor
 * doesn't recognise, so only the fact that it failed is logged.
 */
function logSafeError(e: TraceEntry): string {
  return e.kind === 'd1' ? redactErrorMessage(e.error) : '(kv error; message withheld)'
}

/** One log line for `wrangler tail`: the summary plus the slowest individual ops. */
export function apiTimingLogLine(trace: RequestTrace, s: ApiTimingSummary): string {
  const head =
    `[api-timing] ${s.isolate.cold ? 'COLD' : `warm#${s.isolate.n}`} ${trace.method} ${redactApiPath(trace.path)} ` +
    `${Math.round(s.totalMs)}ms${s.dropped ? ` (dropped ${s.dropped} ops — totals partial)` : ''} | ` +
    s.spans
      .filter((sp) => sp.selfMs >= 1 || sp.ops.d1 || sp.ops.kv)
      .map((sp) => `${sp.name}=${Math.round(sp.selfMs)}ms${sp.ops.d1 || sp.ops.kv ? `(${opsDesc(sp.ops)})` : ''}`)
      .join(' ')
  const slowest = trace.entries
    .filter(topLevel)
    .sort((a, b) => b.durationMs - a.durationMs)
    .slice(0, API_TIMING_LOG_TOP)
    .map(
      (e) =>
        `  ${Math.round(e.durationMs)}ms @${Math.round(e.startMs)} ${e.kind} ${e.op} [${e.span}] ${e.label.slice(0, 120)}` +
        (e.caller ? ` ← ${e.caller}` : '') +
        (e.error ? ` ERROR ${logSafeError(e)}` : '')
    )
  return [head, ...slowest].join('\n')
}

/** Log cold-isolate requests always, warm ones only when slower than API_TIMING_SLOW_LOG_MS. */
export function shouldLogApiTiming(s: ApiTimingSummary): boolean {
  return s.isolate.cold || s.totalMs >= API_TIMING_SLOW_LOG_MS
}

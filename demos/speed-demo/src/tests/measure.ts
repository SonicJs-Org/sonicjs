// Timed fetch helpers for the Tests page.
import { SONIC_URL, API_KEY, useMock } from '../lib/client'
import { mockFetch } from '../lib/mock-data'
import { PAYLOAD_BASE } from '../lib/payload-client'

export interface TimedResponse<T = unknown> {
  url: string
  ms: number
  status: number
  ok: boolean
  headers: Headers
  json: T | null
  /** Server-side time from X-Response-Time ("117ms"), when exposed. */
  serverMs: number | null
  cacheStatus: string | null
  cacheSource: string | null
}

function parseMs(h: string | null): number | null {
  if (!h) return null
  const n = parseFloat(h)
  return Number.isFinite(n) ? Math.round(n) : null
}

/** fetch + body parse, timed with performance.now() — same as the demo grid. */
export async function timedFetch<T = unknown>(
  url: string,
  init: { headers?: Record<string, string>; signal?: AbortSignal; fetchImpl?: typeof fetch } = {},
): Promise<TimedResponse<T>> {
  const f = init.fetchImpl ?? fetch
  const t0 = performance.now()
  const res = await f(url, { headers: init.headers, signal: init.signal })
  const text = await res.text()
  const ms = Math.round(performance.now() - t0)
  let json: T | null = null
  try {
    json = text ? (JSON.parse(text) as T) : null
  } catch {
    json = null
  }
  return {
    url,
    ms,
    status: res.status,
    ok: res.ok,
    headers: res.headers,
    json,
    serverMs: parseMs(res.headers.get('x-response-time')),
    cacheStatus: res.headers.get('x-cache-status'),
    cacheSource: res.headers.get('x-cache-source') ?? res.headers.get('sonicjs-source'),
  }
}

// ── SonicJS ──────────────────────────────────────────────────────────────────

export interface SonicListQuery {
  limit?: number
  offset?: number
  department?: string
  region?: string
  sortByPhone?: boolean
}

/** Same sort the demo grid uses, so warm tests hit the demo's cache entries. */
const PHONE_SORT = JSON.stringify([{ field: 'data.phone', order: 'asc' }])

export function sonicListUrl(q: SonicListQuery = {}): string {
  const p = new URLSearchParams({
    limit: String(q.limit ?? 10),
    offset: String(q.offset ?? 0),
    status: 'published',
  })
  if (q.sortByPhone) p.set('sort', PHONE_SORT)
  // Mock fetch understands the short form; the real API uses data.<field>.
  const prefix = useMock ? '' : 'data.'
  if (q.department) p.set(`where[${prefix}department][equals]`, q.department)
  if (q.region) p.set(`where[${prefix}region][equals]`, q.region)
  return `${SONIC_URL}/api/employees?${p}`
}

export const sonicPath = (path: string) => `${SONIC_URL}${path}`

export function sonicFetch<T = unknown>(
  url: string,
  opts: { signal: AbortSignal; noCache?: boolean },
): Promise<TimedResponse<T>> {
  const headers: Record<string, string> = {}
  if (API_KEY) headers['X-API-Key'] = API_KEY
  if (opts.noCache) headers['Cache-Control'] = 'no-cache'
  return timedFetch<T>(url, {
    headers,
    signal: opts.signal,
    fetchImpl: useMock ? (mockFetch as typeof fetch) : undefined,
  })
}

// ── Payload ──────────────────────────────────────────────────────────────────

export function payloadListUrl(q: { limit?: number; page?: number; department?: string } = {}): string {
  const p = new URLSearchParams({
    limit: String(q.limit ?? 10),
    depth: '1',
    page: String(q.page ?? 1),
    sort: 'phone',
  })
  if (q.department) p.set('where[department.name][equals]', q.department)
  return `${PAYLOAD_BASE}/employees?${p}`
}

export function payloadFetch<T = unknown>(url: string, opts: { signal: AbortSignal }) {
  return timedFetch<T>(url, { signal: opts.signal })
}

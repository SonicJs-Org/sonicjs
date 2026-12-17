/**
 * Data-source scenarios for the Tests page.
 *
 * Each scenario makes real requests (sequentially, unless the scenario is
 * explicitly about concurrency), records every measured sample, asserts on
 * correctness, and returns the metric compared against its budget.
 */
import { sonic } from '../lib/client'
import { DEPT_MAP, REGION_MAP } from '../lib/static-data'
import type { EmployeeRecord, PayloadEmployee } from '../types'
import { BUDGETS, ITERATIONS, OUTLIER_MAX_MS } from './budgets'
import { stat } from './evaluate'
import {
  payloadFetch,
  payloadListUrl,
  sonicFetch,
  sonicListUrl,
  sonicPath,
  type TimedResponse,
} from './measure'
import type { GroupId, TestContext, TestDef } from './types'

interface SonicList {
  data: EmployeeRecord[]
  meta?: { count?: number }
}
interface SonicItem {
  data: EmployeeRecord
}
interface PayloadList {
  docs: PayloadEmployee[]
  totalDocs: number
}

export const GROUPS: { id: GroupId; title: string; blurb: string }[] = [
  { id: 'connectivity', title: 'Connectivity', blurb: 'Can the browser reach each backend and read the headers it needs?' },
  { id: 'caching', title: 'SonicJS caching', blurb: 'Cold vs warm reads, cache keys, and latency outliers.' },
  { id: 'query', title: 'SonicJS query correctness', blurb: 'Pagination, filters, sort, lookups and response shape.' },
  { id: 'payload', title: 'Payload + parity', blurb: 'The comparison backend works and returns the same seed data.' },
  { id: 'h2h', title: 'Head-to-head & load', blurb: 'The race the demo shows, plus a small concurrent burst.' },
]

// ── helpers ──────────────────────────────────────────────────────────────────

function record(ctx: TestContext, label: string, res: TimedResponse) {
  ctx.url(res.url)
  ctx.sample({
    label,
    ms: res.ms,
    serverMs: res.serverMs,
    status: res.status,
    cacheStatus: res.cacheStatus,
    cacheSource: res.cacheSource,
    url: res.url,
  })
}

/** The demo grid's page-1 query — warm tests reuse the demo's cache entry. */
const DEMO_PAGE = { limit: 10, offset: 0, sortByPhone: true }
/** Deep but inside the 500-row mock dataset, so the test also runs in mock mode. */
const DEEP_OFFSET = 400

async function warmSeries(ctx: TestContext, url: string, n: number) {
  ctx.progress('warm-up')
  const warm = await sonicFetch(url, { signal: ctx.signal })
  ctx.url(url)
  ctx.assert('warm-up request returned 200', warm.status === 200, `got ${warm.status}`)
  const results: TimedResponse<SonicList>[] = []
  for (let i = 1; i <= n; i++) {
    ctx.progress(`${i}/${n}`)
    const r = await sonicFetch<SonicList>(url, { signal: ctx.signal })
    record(ctx, `#${i}`, r)
    results.push(r)
  }
  return results
}

const rows = (r: TimedResponse<SonicList>) => r.json?.data ?? []
const isWarmSource = (s: string | null) => s === 'memory' || s === 'kv' || s === 'edge' || s === 'edge-cache'

/** DevTools "Disable cache" makes the browser send Cache-Control: no-cache, which bypasses SonicJS's cache. */
const NO_CACHE_HINT = ' (is DevTools "Disable cache" on? it sends Cache-Control: no-cache)'

// ── scenarios ────────────────────────────────────────────────────────────────

export const SCENARIOS: TestDef[] = [
  // ── A. Connectivity ────────────────────────────────────────────────────────
  {
    id: 'A1',
    group: 'connectivity',
    name: 'SonicJS health',
    description: 'GET /health (after 1 unmeasured connection warm-up) reports status "running".',
    target: 'sonic',
    budget: BUDGETS.health,
    mockSupported: false,
    async run(ctx) {
      // Unmeasured warm-up: A1 is the first call to this origin, so without it the
      // measurement is mostly DNS + TLS + CORS preflight, not the backend.
      ctx.progress('connection warm-up')
      await sonicFetch(sonicPath('/health'), { signal: ctx.signal })
      const r = await sonicFetch<{ status?: string; version?: string }>(sonicPath('/health'), { signal: ctx.signal })
      record(ctx, 'health', r)
      ctx.assert('HTTP 200', r.status === 200, `got ${r.status}`)
      ctx.assert('status is "running"', r.json?.status === 'running', `got ${JSON.stringify(r.json?.status)}`)
      return { value: r.ms, note: r.json?.version ? `SonicJS v${r.json.version}` : undefined }
    },
  },
  {
    id: 'A2',
    group: 'connectivity',
    name: 'Payload reachable',
    description: 'Payload /employees?limit=1 (after 1 unmeasured warm-up) returns one document.',
    target: 'payload',
    budget: BUDGETS.payloadUp,
    mockSupported: false,
    async run(ctx) {
      // Unmeasured warm-up, same reason as A1 (first call to the Payload origin).
      ctx.progress('connection warm-up')
      await payloadFetch(payloadListUrl({ limit: 1 }), { signal: ctx.signal })
      const r = await payloadFetch<PayloadList>(payloadListUrl({ limit: 1 }), { signal: ctx.signal })
      record(ctx, 'payload', r)
      ctx.assert('HTTP 200', r.status === 200, `got ${r.status}`)
      ctx.assert('1 document returned', r.json?.docs?.length === 1, `got ${r.json?.docs?.length ?? 'none'}`)
      return { value: r.ms }
    },
  },
  {
    id: 'A3',
    group: 'connectivity',
    name: 'Cache headers readable (CORS)',
    description: 'Browser JS can read X-Cache-Status / X-Cache-Source cross-origin.',
    target: 'sonic',
    budget: BUDGETS.corsHeaders,
    mockSupported: false,
    async run(ctx) {
      const r = await sonicFetch(sonicListUrl(DEMO_PAGE), { signal: ctx.signal })
      record(ctx, 'list', r)
      ctx.assert('HTTP 200', r.status === 200, `got ${r.status}`)
      ctx.assert('X-Cache-Status readable', r.cacheStatus !== null, 'header missing or not exposed')
      ctx.assert('X-Cache-Source readable', r.cacheSource !== null, 'header missing or not exposed')
      return { value: r.ms }
    },
  },

  // ── B. Caching ─────────────────────────────────────────────────────────────
  {
    id: 'B1',
    group: 'caching',
    name: 'Cold read (bypass cache)',
    description: 'Cache-Control: no-cache forces a D1 read — the origin baseline.',
    target: 'sonic',
    budget: BUDGETS.coldRead,
    mockSupported: false,
    async run(ctx) {
      const r = await sonicFetch<SonicList>(sonicListUrl(DEMO_PAGE), { signal: ctx.signal, noCache: true })
      record(ctx, 'cold', r)
      ctx.assert('HTTP 200', r.status === 200, `got ${r.status}`)
      ctx.assert('served from database', r.cacheSource === 'database', `X-Cache-Source: ${r.cacheSource}`)
      ctx.assert('10 rows', rows(r).length === 10, `got ${rows(r).length}`)
      return { value: r.ms }
    },
  },
  {
    id: 'B2',
    group: 'caching',
    name: 'Warm read (cache hit)',
    description: `1 warm-up, then ${ITERATIONS.warm} reads — every one should be a cache HIT.`,
    target: 'sonic',
    budget: BUDGETS.warmRead,
    mockSupported: true,
    async run(ctx) {
      const res = await warmSeries(ctx, sonicListUrl(DEMO_PAGE), ITERATIONS.warm)
      if (!ctx.mock) {
        const misses = res.filter((r) => r.cacheStatus !== 'HIT').length
        ctx.assert('every read is a HIT', misses === 0, `${misses} MISS${misses === res.length ? NO_CACHE_HINT : ''}`)
        const bad = res.filter((r) => !isWarmSource(r.cacheSource)).map((r) => r.cacheSource)
        ctx.assert('source is memory or kv', bad.length === 0, `got ${bad.join(', ')}`)
      }
      return { value: stat(res.map((r) => r.ms), 'median') }
    },
  },
  {
    id: 'B3',
    group: 'caching',
    name: 'Cache key varies by query',
    description: 'A never-seen offset MISSes, then the identical request HITs.',
    target: 'sonic',
    budget: BUDGETS.cacheKey,
    mockSupported: false,
    async run(ctx) {
      // Unknown params (e.g. ?_t=) are NOT part of the cache key, so vary a real one.
      const offset = 1000 + Math.floor(Math.random() * 40_000)
      const url = sonicListUrl({ limit: 10, offset })
      ctx.progress('first (expect MISS)')
      const first = await sonicFetch(url, { signal: ctx.signal })
      record(ctx, `1st offset=${offset}`, first)
      ctx.assert('1st request is a MISS', first.cacheStatus === 'MISS', `got ${first.cacheStatus}/${first.cacheSource}`)
      ctx.progress('second (expect HIT)')
      const second = await sonicFetch(url, { signal: ctx.signal })
      record(ctx, '2nd (same URL)', second)
      ctx.assert('2nd request is a HIT', second.cacheStatus === 'HIT', `got ${second.cacheStatus}/${second.cacheSource}${second.cacheSource === 'database' ? NO_CACHE_HINT : ''}`)
      return { value: second.ms, note: `1st (uncached) took ${first.ms}ms; budget applies to the 2nd` }
    },
  },
  {
    id: 'B4',
    group: 'caching',
    name: 'Warm consistency / outliers',
    description: `${ITERATIONS.consistency} sequential warm reads — p95 in budget and no read over ${OUTLIER_MAX_MS}ms.`,
    target: 'sonic',
    budget: BUDGETS.consistency,
    mockSupported: true,
    async run(ctx) {
      const res = await warmSeries(ctx, sonicListUrl(DEMO_PAGE), ITERATIONS.consistency)
      const ms = res.map((r) => r.ms)
      const max = Math.max(...ms)
      if (!ctx.mock) ctx.assert(`no read over ${OUTLIER_MAX_MS}ms`, max <= OUTLIER_MAX_MS, `slowest ${max}ms`)
      return { value: stat(ms, 'p95'), note: `min ${Math.min(...ms)}ms · median ${stat(ms, 'median')}ms · max ${max}ms` }
    },
  },
  {
    id: 'B5',
    group: 'caching',
    name: 'Cache speedup vs origin',
    description: 'Median warm read should be well under a cold D1 read.',
    target: 'sonic',
    budget: BUDGETS.cacheSpeedup,
    mockSupported: false,
    async run(ctx) {
      const url = sonicListUrl(DEMO_PAGE)
      const cold: number[] = []
      for (let i = 1; i <= 3; i++) {
        ctx.progress(`cold ${i}/3`)
        const r = await sonicFetch(url, { signal: ctx.signal, noCache: true })
        record(ctx, `cold #${i}`, r)
        cold.push(r.ms)
      }
      const warm: number[] = []
      for (let i = 1; i <= 3; i++) {
        ctx.progress(`warm ${i}/3`)
        const r = await sonicFetch(url, { signal: ctx.signal })
        record(ctx, `warm #${i}`, r)
        warm.push(r.ms)
      }
      const c = stat(cold, 'median')!
      const w = stat(warm, 'median')!
      return { value: c / Math.max(w, 1), note: `cold median ${c}ms ÷ warm median ${w}ms` }
    },
  },

  // ── C. Query correctness ───────────────────────────────────────────────────
  {
    id: 'C1',
    group: 'query',
    name: 'List page 1 (SDK)',
    description: `@sonicjs-cms/sdk listWithHeaders — 1 warm-up + ${ITERATIONS.warm} timed calls.`,
    target: 'sonic',
    budget: BUDGETS.sdkList,
    mockSupported: true,
    async run(ctx) {
      const call = () =>
        sonic.collection('employees').listWithHeaders({
          limit: 10,
          offset: 0,
          status: 'published',
          sort: JSON.stringify([{ field: 'data.phone', order: 'asc' }]),
        })
      ctx.url(sonicListUrl(DEMO_PAGE))
      ctx.progress('warm-up')
      await call()
      const ms: number[] = []
      for (let i = 1; i <= ITERATIONS.warm; i++) {
        if (ctx.signal.aborted) throw ctx.signal.reason
        ctx.progress(`${i}/${ITERATIONS.warm}`)
        const t0 = performance.now()
        const { data, headers } = await call()
        const t = Math.round(performance.now() - t0)
        ms.push(t)
        ctx.sample({
          label: `#${i}`,
          ms: t,
          status: 200,
          cacheStatus: headers.get('x-cache-status'),
          cacheSource: headers.get('x-cache-source') ?? headers.get('sonicjs-source'),
        })
        if (i === 1) {
          ctx.assert('10 rows', data.data.length === 10, `got ${data.data.length}`)
          ctx.assert('meta.count === 10', data.meta?.count === 10, `got ${data.meta?.count}`)
        }
      }
      return { value: stat(ms, 'median') }
    },
  },
  {
    id: 'C2',
    group: 'query',
    name: 'Deep pagination',
    description: `offset=${DEEP_OFFSET} returns a full page of different records than page 1.`,
    target: 'sonic',
    budget: BUDGETS.deepPage,
    mockSupported: true,
    async run(ctx) {
      const first = await sonicFetch<SonicList>(sonicListUrl(DEMO_PAGE), { signal: ctx.signal })
      ctx.url(first.url)
      const r = await sonicFetch<SonicList>(sonicListUrl({ ...DEMO_PAGE, offset: DEEP_OFFSET }), { signal: ctx.signal })
      record(ctx, `offset ${DEEP_OFFSET}`, r)
      ctx.assert('HTTP 200', r.status === 200, `got ${r.status}`)
      ctx.assert('10 rows', rows(r).length === 10, `got ${rows(r).length}`)
      const p1 = new Set(rows(first).map((e) => e.id))
      const overlap = rows(r).filter((e) => p1.has(e.id)).length
      ctx.assert('no overlap with page 1', overlap === 0, `${overlap} shared ids`)
      return { value: r.ms }
    },
  },
  ...(
    [
      { id: 'C3', name: 'Filter: department', dept: 'dept-design', region: undefined },
      { id: 'C4', name: 'Filter: region', dept: undefined, region: 'region-apac' },
      { id: 'C5', name: 'Filter: department + region', dept: 'dept-design', region: 'region-apac' },
    ] as const
  ).map<TestDef>((f) => ({
    id: f.id,
    group: 'query',
    name: f.name,
    description: `Every row matches ${[f.dept && DEPT_MAP.get(f.dept)?.name, f.region && REGION_MAP.get(f.region)?.name].filter(Boolean).join(' + ')}.`,
    target: 'sonic',
    budget: BUDGETS.filter,
    mockSupported: true,
    async run(ctx) {
      const r = await sonicFetch<SonicList>(
        sonicListUrl({ ...DEMO_PAGE, department: f.dept, region: f.region }),
        { signal: ctx.signal },
      )
      record(ctx, 'filtered', r)
      ctx.assert('HTTP 200', r.status === 200, `got ${r.status}`)
      ctx.assert('at least 1 row', rows(r).length > 0, 'empty result')
      if (f.dept) {
        const bad = rows(r).filter((e) => e.data.department !== f.dept).length
        ctx.assert(`all rows department = ${f.dept}`, bad === 0, `${bad} mismatched`)
      }
      if (f.region) {
        const bad = rows(r).filter((e) => e.data.region !== f.region).length
        ctx.assert(`all rows region = ${f.region}`, bad === 0, `${bad} mismatched`)
      }
      return { value: r.ms }
    },
  })),
  {
    id: 'C6',
    group: 'query',
    name: 'Sort by phone (asc)',
    description: 'JSON sort spec is honored — phones strictly ascending.',
    target: 'sonic',
    budget: BUDGETS.sort,
    mockSupported: true,
    async run(ctx) {
      const r = await sonicFetch<SonicList>(sonicListUrl({ ...DEMO_PAGE, offset: 20 }), { signal: ctx.signal })
      record(ctx, 'sorted', r)
      const phones = rows(r).map((e) => e.data.phone)
      ctx.assert('10 rows', phones.length === 10, `got ${phones.length}`)
      const unsorted = phones.findIndex((p, i) => i > 0 && phones[i - 1].localeCompare(p) >= 0)
      ctx.assert('strictly ascending', unsorted === -1, unsorted === -1 ? undefined : `${phones[unsorted - 1]} ≥ ${phones[unsorted]}`)
      return { value: r.ms }
    },
  },
  {
    id: 'C7',
    group: 'query',
    name: 'Empty result',
    description: 'A filter that matches nothing returns 200 with zero rows (not an error).',
    target: 'sonic',
    budget: BUDGETS.empty,
    mockSupported: true,
    async run(ctx) {
      const r = await sonicFetch<SonicList>(sonicListUrl({ ...DEMO_PAGE, department: 'dept-does-not-exist' }), { signal: ctx.signal })
      record(ctx, 'empty', r)
      ctx.assert('HTTP 200', r.status === 200, `got ${r.status}`)
      ctx.assert('0 rows', rows(r).length === 0, `got ${rows(r).length}`)
      return { value: r.ms }
    },
  },
  {
    id: 'C8',
    group: 'query',
    name: 'Single record by id',
    description: 'GET /api/employees/emp-1 returns that employee.',
    target: 'sonic',
    budget: BUDGETS.single,
    mockSupported: false,
    async run(ctx) {
      const r = await sonicFetch<SonicItem>(sonicPath('/api/employees/emp-1'), { signal: ctx.signal })
      record(ctx, 'emp-1', r)
      ctx.assert('HTTP 200', r.status === 200, `got ${r.status}`)
      ctx.assert('id is emp-1', r.json?.data?.id === 'emp-1', `got ${r.json?.data?.id}`)
      return { value: r.ms }
    },
  },
  {
    id: 'C9',
    group: 'query',
    name: 'Not found',
    description: 'An unknown id returns a clean 404, not a 500.',
    target: 'sonic',
    budget: BUDGETS.notFound,
    mockSupported: false,
    async run(ctx) {
      const r = await sonicFetch(sonicPath('/api/employees/does-not-exist-404'), { signal: ctx.signal })
      record(ctx, 'unknown id', r)
      ctx.assert('HTTP 404', r.status === 404, `got ${r.status}`)
      return { value: r.ms }
    },
  },
  {
    id: 'C10',
    group: 'query',
    name: 'Response shape',
    description: 'Every row has all employee fields and resolvable department/region ids.',
    target: 'sonic',
    budget: BUDGETS.schema,
    mockSupported: true,
    async run(ctx) {
      const r = await sonicFetch<SonicList>(sonicListUrl(DEMO_PAGE), { signal: ctx.signal })
      record(ctx, 'list', r)
      const fields = ['first_name', 'last_name', 'department', 'job_title', 'region', 'email', 'phone', 'avatar_seed'] as const
      const list = rows(r)
      ctx.assert('rows returned', list.length > 0, 'empty')
      const missing = list.flatMap((e) => fields.filter((f) => !e.data?.[f]).map((f) => `${e.id}.${f}`))
      ctx.assert('all 8 fields present', missing.length === 0, missing.slice(0, 3).join(', '))
      const badDept = list.filter((e) => !DEPT_MAP.has(e.data.department)).map((e) => e.data.department)
      ctx.assert('department ids resolve', badDept.length === 0, badDept.join(', '))
      const badRegion = list.filter((e) => !REGION_MAP.has(e.data.region)).map((e) => e.data.region)
      ctx.assert('region ids resolve', badRegion.length === 0, badRegion.join(', '))
      return { value: r.ms }
    },
  },

  // ── D. Payload + parity ────────────────────────────────────────────────────
  {
    id: 'D1',
    group: 'payload',
    name: 'Payload page 1 (depth=1)',
    description: '10 docs with department and region relations inlined.',
    target: 'payload',
    budget: BUDGETS.payloadList,
    mockSupported: false,
    async run(ctx) {
      const r = await payloadFetch<PayloadList>(payloadListUrl(), { signal: ctx.signal })
      record(ctx, 'page 1', r)
      const docs = r.json?.docs ?? []
      ctx.assert('HTTP 200', r.status === 200, `got ${r.status}`)
      ctx.assert('10 docs', docs.length === 10, `got ${docs.length}`)
      ctx.assert('relations inlined', docs.every((d) => typeof d.department === 'object' && !!d.region?.name), 'got ids instead of objects')
      return { value: r.ms, note: r.json?.totalDocs ? `${r.json.totalDocs.toLocaleString()} total docs` : undefined }
    },
  },
  {
    id: 'D2',
    group: 'payload',
    name: 'Payload filter by department',
    description: 'where[department.name]=Design — every doc is in Design.',
    target: 'payload',
    budget: BUDGETS.payloadFilter,
    mockSupported: false,
    async run(ctx) {
      const r = await payloadFetch<PayloadList>(payloadListUrl({ department: 'Design' }), { signal: ctx.signal })
      record(ctx, 'Design', r)
      const docs = r.json?.docs ?? []
      ctx.assert('HTTP 200', r.status === 200, `got ${r.status}`)
      ctx.assert('at least 1 doc', docs.length > 0, 'empty')
      const bad = docs.filter((d) => d.department?.name !== 'Design').length
      ctx.assert('all docs in Design', bad === 0, `${bad} mismatched`)
      return { value: r.ms }
    },
  },
  {
    id: 'D3',
    group: 'payload',
    name: 'Cross-backend parity',
    description: 'Page 1 sorted by phone is the same 10 people, in order, on both backends.',
    target: 'both',
    budget: BUDGETS.parity,
    mockSupported: false,
    async run(ctx) {
      const [s, p] = await Promise.all([
        sonicFetch<SonicList>(sonicListUrl(DEMO_PAGE), { signal: ctx.signal }),
        payloadFetch<PayloadList>(payloadListUrl(), { signal: ctx.signal }),
      ])
      record(ctx, 'SonicJS', s)
      record(ctx, 'Payload', p)
      const sRows = rows(s)
      const pDocs = p.json?.docs ?? []
      ctx.assert('both returned 10', sRows.length === 10 && pDocs.length === 10, `sonic ${sRows.length}, payload ${pDocs.length}`)
      const phoneDiff = sRows.findIndex((e, i) => e.data.phone !== pDocs[i]?.phone)
      ctx.assert('same phones in same order', phoneDiff === -1, phoneDiff === -1 ? undefined : `row ${phoneDiff + 1}: ${sRows[phoneDiff]?.data.phone} vs ${pDocs[phoneDiff]?.phone}`)
      const nameDiff = sRows.findIndex((e, i) => `${e.data.first_name} ${e.data.last_name}` !== `${pDocs[i]?.firstName} ${pDocs[i]?.lastName}`)
      ctx.assert('same names', nameDiff === -1, nameDiff === -1 ? undefined : `row ${nameDiff + 1}`)
      const deptDiff = sRows.findIndex((e, i) => DEPT_MAP.get(e.data.department)?.name !== pDocs[i]?.department?.name)
      ctx.assert('same departments', deptDiff === -1, deptDiff === -1 ? undefined : `row ${deptDiff + 1}`)
      return { value: Math.max(s.ms, p.ms), note: `SonicJS ${s.ms}ms · Payload ${p.ms}ms` }
    },
  },

  // ── E. Head-to-head & load ─────────────────────────────────────────────────
  {
    id: 'E1',
    group: 'h2h',
    name: 'Race: SonicJS vs Payload',
    description: `${ITERATIONS.race} rounds, both fired at once with the demo's query.`,
    target: 'both',
    budget: BUDGETS.race,
    mockSupported: false,
    async run(ctx) {
      const sMs: number[] = []
      const pMs: number[] = []
      for (let i = 1; i <= ITERATIONS.race; i++) {
        ctx.progress(`round ${i}/${ITERATIONS.race}`)
        const [s, p] = await Promise.all([
          sonicFetch(sonicListUrl(DEMO_PAGE), { signal: ctx.signal }),
          payloadFetch(payloadListUrl(), { signal: ctx.signal }),
        ])
        ctx.url(s.url)
        ctx.url(p.url)
        record(ctx, `#${i} SonicJS`, s)
        ctx.sample({ label: `#${i} Payload`, ms: p.ms, status: p.status, url: p.url })
        sMs.push(s.ms)
        pMs.push(p.ms)
      }
      const s = stat(sMs, 'median')!
      const p = stat(pMs, 'median')!
      return { value: p / Math.max(s, 1), note: `Payload median ${p}ms ÷ SonicJS median ${s}ms` }
    },
  },
  {
    id: 'E2',
    group: 'h2h',
    name: 'Concurrent burst',
    description: `${ITERATIONS.burst} warm SonicJS reads in parallel — all succeed, slowest in budget.`,
    target: 'sonic',
    budget: BUDGETS.burst,
    mockSupported: true,
    async run(ctx) {
      const url = sonicListUrl(DEMO_PAGE)
      ctx.progress('warm-up')
      await sonicFetch(url, { signal: ctx.signal })
      ctx.progress(`${ITERATIONS.burst} in flight`)
      const res = await Promise.all(
        Array.from({ length: ITERATIONS.burst }, () => sonicFetch(url, { signal: ctx.signal })),
      )
      res.forEach((r, i) => record(ctx, `#${i + 1}`, r))
      const failed = res.filter((r) => r.status !== 200).length
      ctx.assert(`all ${ITERATIONS.burst} returned 200`, failed === 0, `${failed} failed`)
      const ms = res.map((r) => r.ms)
      return { value: stat(ms, 'max'), note: `median ${stat(ms, 'median')}ms · max ${Math.max(...ms)}ms` }
    },
  },
]

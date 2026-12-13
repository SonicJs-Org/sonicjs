// @ts-nocheck
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { Hono } from 'hono'
import { DEFAULT_QUERY_TRACE_SETTINGS } from '../../../plugins/core-plugins/query-trace-plugin/constants'

// Plugin state is INACTIVE throughout: /api timing must not depend on it (and must not read it).
const getState = vi.fn(async () => ({ active: false, settings: { ...DEFAULT_QUERY_TRACE_SETTINGS } }))
vi.mock('../../../plugins/core-plugins/query-trace-plugin/state', () => ({
  getQueryTraceState: (...a: any[]) => getState(...a),
  invalidateQueryTraceState: () => {},
}))

import { queryTraceMiddleware } from '../../../plugins/core-plugins/query-trace-plugin/middleware/query-trace-middleware'
import {
  apiServerTimingValue,
  apiTimingLogLine,
  isApiServerTimingEnabled,
  isApiTimingRequest,
  isCredentialedRequest,
  redactApiPath,
  markIsolateRequest,
  resetIsolateStatsForTests,
  shouldLogApiTiming,
  summarizeApiTrace,
} from '../../../plugins/core-plugins/query-trace-plugin/services/api-timing'
import { RequestTrace } from '../../../utils/request-trace/trace-context'
import { traceSpan } from '../../../utils/request-trace/trace-span'

const mkDb = () => ({
  prepare: (sql: string) => {
    const st = {
      bind: () => st,
      all: async () => ({ results: [], meta: { duration: 1 } }),
      first: async () => null,
      run: async () => ({ meta: { duration: 1 } }),
      raw: async () => [],
    }
    return st
  },
  batch: async (s: any[]) => s.map(() => ({ results: [], meta: {} })),
})
const mkKv = () => ({ get: async () => null, put: async () => {}, delete: async () => {}, list: async () => ({ keys: [] }) })

/** Mirrors app.ts order: query-trace middleware, then a traced "bootstrap" span, then the route. */
function mkApp() {
  const app = new Hono()
  app.use('*', queryTraceMiddleware())
  app.use(
    '*',
    traceSpan('bootstrap', async (c, next) => {
      await c.env.CACHE_KV.get('_sonicjs_bootstrap_flag')
      await c.env.DB.prepare('select 1 from documents where id = ?').bind('x').first()
      return next()
    })
  )
  app.get('/api/employees', async (c) => {
    await c.env.DB.prepare('select * from documents where type_id = ?').bind('employees').all()
    return c.json({ data: [] })
  })
  app.post('/api/employees', (c) => c.json({ ok: true }))
  // A handler returning a Response with immutable headers (like a passthrough fetch).
  app.get('/api/passthrough', () => {
    const r = new Response('{}', { headers: { 'content-type': 'application/json' } })
    Object.defineProperty(r, 'headers', { value: Object.freeze(new Proxy(new Headers(r.headers), {
      get: (t, k) => (k === 'set' ? () => { throw new TypeError('immutable') } : Reflect.get(t, k).bind?.(t) ?? Reflect.get(t, k)),
    })) })
    return r
  })
  app.get('/admin/x', (c) => c.html('<body></body>'))
  app.get('/health', (c) => c.json({ ok: true }))
  return app
}
const env = (on = true) => ({ DB: mkDb(), CACHE_KV: mkKv(), ...(on ? { API_SERVER_TIMING: 'true' } : {}) })

let log: ReturnType<typeof vi.spyOn>
beforeEach(() => {
  resetIsolateStatsForTests()
  getState.mockClear()
  log = vi.spyOn(console, 'log').mockImplementation(() => {})
})
afterEach(() => log.mockRestore())

describe('API Server-Timing (API_SERVER_TIMING)', () => {
  it('is off unless the env var is exactly "true"', async () => {
    expect(isApiServerTimingEnabled({ API_SERVER_TIMING: 'true' })).toBe(true)
    expect(isApiServerTimingEnabled({ API_SERVER_TIMING: '1' })).toBe(false)
    expect(isApiServerTimingEnabled({})).toBe(false)
    expect(isApiServerTimingEnabled(undefined)).toBe(false)

    const res = await mkApp().request('/api/employees', {}, env(false))
    expect(res.status).toBe(200)
    expect(res.headers.get('server-timing')).toBeNull()
    expect(log).not.toHaveBeenCalled()
  })

  it('emits cold Server-Timing with per-span D1/KV counts, without reading plugin state', async () => {
    const res = await mkApp().request('/api/employees', {}, env())
    expect(res.status).toBe(200)
    const st = res.headers.get('server-timing')!
    expect(st).toContain('isolate;desc="cold"')
    expect(st).toMatch(/total;dur=[\d.]+/)
    expect(st).toMatch(/bootstrap;dur=[\d.]+;desc="d1 1\/\d+ms kv 1\/\d+ms"/)
    expect(st).toMatch(/handler;dur=[\d.]+;desc="d1 1\/\d+ms"/)
    expect(st).toContain('d1;dur=')
    expect(st).toContain('desc="2 q"')
    expect(st).toContain('desc="1 ops"')
    expect(res.headers.get('timing-allow-origin')).toBe('*')
    expect(getState).not.toHaveBeenCalled()
  })

  it('never leaks SQL text, keys or bound values into the header', async () => {
    const res = await mkApp().request('/api/employees', {}, env())
    const st = res.headers.get('server-timing')!
    expect(st).not.toMatch(/select|documents|employees|_sonicjs_bootstrap_flag/i)
  })

  it('second request on the same isolate is warm and not logged', async () => {
    const app = mkApp()
    await app.request('/api/employees', {}, env())
    expect(log).toHaveBeenCalledTimes(1)
    expect(String(log.mock.calls[0][0])).toMatch(/^\[api-timing\] COLD GET \/api\/employees \d+ms \| bootstrap=/)

    const res = await app.request('/api/employees', {}, env())
    expect(res.headers.get('server-timing')).toMatch(/isolate;desc="warm #2 age \d+s"/)
    expect(log).toHaveBeenCalledTimes(1)
  })

  it('a non-API request that warmed the isolate first makes the first API request warm', async () => {
    const app = mkApp()
    await app.request('/health', {}, env())
    const res = await app.request('/api/employees', {}, env())
    expect(res.headers.get('server-timing')).toMatch(/isolate;desc="warm #2 age \d+s"/)
    expect(log).not.toHaveBeenCalled()
  })

  it('only traces public reads: POST /api gets no timing headers', async () => {
    const res = await mkApp().request('/api/employees', { method: 'POST' }, env())
    expect(res.status).toBe(200)
    expect(res.headers.get('server-timing')).toBeNull()
    expect(res.headers.get('timing-allow-origin')).toBeNull()
    expect(isApiTimingRequest('HEAD', '/api/x')).toBe(true)
    expect(isApiTimingRequest('PUT', '/api/x')).toBe(false)
    expect(isApiTimingRequest('GET', '/admin/api/x')).toBe(false)
  })

  it('HEAD /api gets timing headers through the real middleware path', async () => {
    const res = await mkApp().request('/api/employees', { method: 'HEAD' }, env())
    expect(res.status).toBe(200)
    expect(res.headers.get('server-timing')).toContain('isolate;desc="cold"')
    expect(res.headers.get('timing-allow-origin')).toBe('*')
  })

  it.each([
    ['cookie', 'sonicjs_session=abc'],
    ['authorization', 'Bearer t0k'],
    ['x-api-key', 'k3y'],
  ])('credentialed GET (%s) is traced and logged but gets no timing headers', async (name, value) => {
    const res = await mkApp().request('/api/employees', { headers: { [name]: value } }, env())
    expect(res.status).toBe(200)
    expect(res.headers.get('server-timing')).toBeNull()
    expect(res.headers.get('timing-allow-origin')).toBeNull()
    expect(log).toHaveBeenCalledTimes(1)
    expect(String(log.mock.calls[0][0])).toMatch(/^\[api-timing\] COLD GET \/api\/employees /)
    expect(isCredentialedRequest(() => undefined)).toBe(false)
  })

  it('stamps the producing cf-ray so an edge-cache replay is detectable; ignores malformed rays', async () => {
    const app = mkApp()
    const ok = await app.request('/api/employees', { headers: { 'cf-ray': 'a643bfc94c9f4b0a-MIA' } }, env())
    expect(ok.headers.get('server-timing')).toContain('ray;desc="a643bfc94c9f4b0a-MIA"')
    const bad = await app.request('/api/employees', { headers: { 'cf-ray': 'x", evil;dur=1' } }, env())
    expect(bad.headers.get('server-timing')).not.toContain('ray;')
    expect(bad.headers.get('server-timing')).not.toContain('evil')
  })

  it('re-wraps responses with immutable headers instead of dropping the timing', async () => {
    const res = await mkApp().request('/api/passthrough', {}, env())
    expect(res.status).toBe(200)
    expect(res.headers.get('server-timing')).toContain('isolate;desc="cold"')
    expect(await res.text()).toBe('{}')
  })

  it('does not trace non-API paths (admin keeps its own plugin-state gating)', async () => {
    const res = await mkApp().request('/admin/x', {}, env())
    expect(res.headers.get('server-timing')).toBeNull()
    expect(getState).toHaveBeenCalled() // admin path still consults plugin state as before
  })
})

describe('api-timing pure helpers', () => {
  const mkTrace = () => {
    const t = new RequestTrace('GET', '/api/employees', 100, false)
    t.spans.push({ name: 'bootstrap', startMs: 0, durationMs: 900, selfMs: 800 })
    t.spans.push({ name: 'boot', startMs: 800, durationMs: 120, selfMs: 100 })
    const base = { fingerprint: 'f', tables: [], params: [], cache: null }
    t.spanStack.push('bootstrap')
    t.record({ ...base, kind: 'kv', op: 'get', label: 'bootstrap:<key>', startMs: 1, durationMs: 700 })
    t.record({ ...base, kind: 'd1', op: 'SELECT', label: 'SELECT ?', startMs: 702, durationMs: 90 })
    t.spanStack.pop()
    t.spanStack.push('boot')
    t.record({ ...base, kind: 'd1', op: 'SELECT', label: 'SELECT email settings', startMs: 800, durationMs: 80 })
    t.spanStack.pop()
    t.record({ ...base, kind: 'd1', op: 'SELECT', label: 'SELECT employees', startMs: 950, durationMs: 40 })
    return t
  }

  it('attributes ops and self time to spans, remainder to handler', () => {
    const s = summarizeApiTrace(mkTrace(), { cold: true, n: 1, ageMs: 0 }, 1000)
    expect(s.spans.map((x) => x.name)).toEqual(['bootstrap', 'boot', 'handler'])
    expect(s.spans[0]).toMatchObject({ selfMs: 800, ops: { d1: 1, kv: 1, kvMs: 700, d1Ms: 90 } })
    expect(s.spans[1]).toMatchObject({ selfMs: 100, ops: { d1: 1, kv: 0 } })
    expect(s.spans[2]).toMatchObject({ selfMs: 100, ops: { d1: 1 } })
    expect(s.ops).toMatchObject({ d1: 3, kv: 1 })
    expect(apiServerTimingValue(s)).toBe(
      'isolate;desc="cold", total;dur=1000, bootstrap;dur=800;desc="d1 1/90ms kv 1/700ms", ' +
        'boot;dur=100;desc="d1 1/80ms", handler;dur=100;desc="d1 1/40ms", d1;dur=210;desc="3 q", kv;dur=700;desc="1 ops"'
    )
  })

  it('log line lists the slowest ops first with their span', () => {
    const t = mkTrace()
    const s = summarizeApiTrace(t, { cold: true, n: 1, ageMs: 0 }, 1000)
    const lines = apiTimingLogLine(t, s).split('\n')
    expect(lines[0]).toBe('[api-timing] COLD GET /api/employees 1000ms | bootstrap=800ms(d1 1/90ms kv 1/700ms) boot=100ms(d1 1/80ms) handler=100ms(d1 1/40ms)')
    expect(lines[1]).toContain('700ms @1 kv get [bootstrap]')
    expect(lines[2]).toContain('90ms @702 d1 SELECT [bootstrap]')
  })

  it('orders spans by start time, not completion order', () => {
    const t = new RequestTrace('GET', '/api/x', 100, false)
    // Nested span completes (and is recorded) before its parent.
    t.spans.push({ name: 'inner', startMs: 50, durationMs: 10, selfMs: 10 })
    t.spans.push({ name: 'outer', startMs: 0, durationMs: 100, selfMs: 90 })
    const s = summarizeApiTrace(t, { cold: true, n: 1, ageMs: 0 }, 100)
    expect(s.spans.map((x) => x.name)).toEqual(['outer', 'inner', 'handler'])
  })

  it('surfaces dropped ops in header and log', () => {
    const t = mkTrace()
    t.dropped = 7
    const s = summarizeApiTrace(t, { cold: true, n: 1, ageMs: 0 }, 1000)
    expect(apiServerTimingValue(s)).toContain('dropped;desc="7 ops not recorded; totals partial"')
    expect(apiTimingLogLine(t, s).split('\n')[0]).toContain('(dropped 7 ops — totals partial)')
  })

  it('redacts deep path segments and error text in the log', () => {
    expect(redactApiPath('/api/employees')).toBe('/api/employees')
    expect(redactApiPath('/api/employees/emp-1')).toBe('/api/employees/:param')
    expect(redactApiPath('/api/users/jane@example.com/sessions')).toBe('/api/users/:param/:param')
    // The resource segment itself is user-controlled on unmatched routes.
    expect(redactApiPath('/api/jane@example.com')).toBe('/api/:param')
    expect(redactApiPath('/api/550e8400-e29b-41d4-a716-446655440000')).toBe('/api/:param')
    expect(redactApiPath('/api/a%40b')).toBe('/api/:param')
    expect(redactApiPath('/api/content-types')).toBe('/api/content-types')
    expect(redactApiPath('/api/')).toBe('/api/')
    const t = new RequestTrace('GET', '/api/users/jane@example.com', 100, false)
    t.record({ kind: 'kv', op: 'get', label: 'user:<key>', fingerprint: 'f', tables: [], params: [], cache: null,
      startMs: 0, durationMs: 5, error: "KV GET failed for key 'user:jane@example.com' (token=abc123)" })
    const line = apiTimingLogLine(t, summarizeApiTrace(t, { cold: true, n: 1, ageMs: 0 }, 10))
    expect(line).not.toContain('jane@example.com')
    expect(line).not.toContain('abc123')
    expect(line).toContain('/api/users/:param')
    expect(line).toContain('ERROR (kv error; message withheld)')
  })

  it('logs cold or slow requests only', () => {
    const t = mkTrace()
    expect(shouldLogApiTiming(summarizeApiTrace(t, { cold: true, n: 1, ageMs: 0 }, 10))).toBe(true)
    expect(shouldLogApiTiming(summarizeApiTrace(t, { cold: false, n: 5, ageMs: 9 }, 10))).toBe(false)
    expect(shouldLogApiTiming(summarizeApiTrace(t, { cold: false, n: 5, ageMs: 9 }, 1500))).toBe(true)
  })

  it('markIsolateRequest: first call is cold, later calls count up', () => {
    expect(markIsolateRequest(1000)).toEqual({ cold: true, n: 1, ageMs: 0 })
    expect(markIsolateRequest(4000)).toEqual({ cold: false, n: 2, ageMs: 3000 })
  })
})

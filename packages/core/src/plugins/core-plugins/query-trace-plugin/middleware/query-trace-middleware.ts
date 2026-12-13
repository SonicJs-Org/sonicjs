import type { Context, MiddlewareHandler, Next } from 'hono'
import { deleteCookie, getCookie, setCookie } from 'hono/cookie'
import { RequestTrace, loadAsyncLocalStorage, runWithTrace, wrapTraceBindings } from '../../../../utils/request-trace'
import { QUERY_TRACE_COOKIE } from '../constants'
import { getQueryTraceState } from '../state'
import { analyze, serverTimingValue } from '../services/analyze'
import { renderTracePanel } from '../components/trace-panel'
import {
  apiServerTimingValue,
  apiTimingLogLine,
  isApiServerTimingEnabled,
  isApiTimingRequest,
  isCredentialedRequest,
  markIsolateRequest,
  shouldLogApiTiming,
  summarizeApiTrace,
  type IsolateInfo,
} from '../services/api-timing'

/** Upper bound on recorded ops for an API trace; a cold start is ~50–100. */
const API_TRACE_MAX_ENTRIES = 500

/**
 * Trace one public GET/HEAD /api request and attach an aggregate Server-Timing header. Caller stacks
 * are only captured on the cold request (it's the one we want attributed, and the only one paying).
 */
async function traceApiRequest(c: Context, next: Next, isolate: IsolateInfo): Promise<void> {
  if (!(await loadAsyncLocalStorage())) return next()

  const trace = new RequestTrace(c.req.method, new URL(c.req.url).pathname, API_TRACE_MAX_ENTRIES, isolate.cold)
  try {
    await runWithTrace(trace, () => next())
  } finally {
    trace.closed = true
  }

  const summary = summarizeApiTrace(trace, isolate, trace.now(), c.req.header('cf-ray') ?? undefined)
  if (shouldLogApiTiming(summary)) console.log(apiTimingLogLine(trace, summary))
  // Credentialed callers (cookie / Authorization / X-API-Key) are still traced and logged, but get
  // no timing headers: those responses can be per-user, and `Timing-Allow-Origin: *` is only
  // justified for anonymous public reads.
  if (isCredentialedRequest((name) => c.req.header(name))) return

  const timing = apiServerTimingValue(summary)
  try {
    c.res.headers.set('Server-Timing', timing)
    // Anonymous public reads only (see isApiTimingRequest + isCredentialedRequest) — lets cross-origin pages read it
    // via PerformanceResourceTiming.serverTiming / DevTools.
    c.res.headers.set('Timing-Allow-Origin', '*')
  } catch {
    // Immutable headers (e.g. a passthrough fetch Response): re-wrap with copied headers.
    const res = c.res
    const headers = new Headers(res.headers)
    headers.set('Server-Timing', timing)
    headers.set('Timing-Allow-Origin', '*')
    c.res = undefined as any // Hono's setter re-copies old headers; clear first (same as the panel path)
    c.res = new Response(res.body, { status: res.status, statusText: res.statusText, headers })
  }
}

/**
 * Core-mounted request tracing. Always installs passthrough binding proxies
 * (so singletons seeded by any request hold proxies), then traces only
 * /admin requests when the plugin is active and the caller opted in.
 */
export const queryTraceMiddleware = (): MiddlewareHandler => async (c, next) => {
  const rawDb = (c.env as any)?.DB
  if (c.env) c.env = wrapTraceBindings(c.env as any) as typeof c.env

  const url = new URL(c.req.url)
  const p = url.pathname

  // Opt-in cold-start diagnostics for the public API (API_SERVER_TIMING="true").
  // Independent of the plugin's D1-stored state on purpose — see services/api-timing.ts.
  // Every request is counted so "cold" means the isolate's first request, not its first API one.
  if (isApiServerTimingEnabled(c.env)) {
    const isolate = markIsolateRequest()
    if (isApiTimingRequest(c.req.method, p)) return traceApiRequest(c, next, isolate)
  }

  if (p !== '/admin' && !p.startsWith('/admin/')) return next()
  if (!rawDb) return next()

  const state = await getQueryTraceState(rawDb)
  if (!state.active) return next()

  const toggle = url.searchParams.get('trace')
  if (toggle === '1' || toggle === '0') {
    if (toggle === '1') {
      setCookie(c, QUERY_TRACE_COOKIE, '1', {
        path: '/admin',
        httpOnly: true,
        sameSite: 'Lax',
        secure: url.protocol === 'https:',
        maxAge: 7 * 24 * 60 * 60,
      })
    } else {
      deleteCookie(c, QUERY_TRACE_COOKIE, { path: '/admin' })
    }
    url.searchParams.delete('trace')
    return c.redirect(url.pathname + url.search)
  }

  const optedIn = getCookie(c, QUERY_TRACE_COOKIE) === '1'
  if (state.settings.visibility !== 'all-admins' && !optedIn) return next()
  if (!(await loadAsyncLocalStorage())) return next()

  const trace = new RequestTrace(c.req.method, p, state.settings.maxEntries, state.settings.captureCallers)
  try {
    await runWithTrace(trace, () => next())
  } finally {
    trace.closed = true
  }

  // Role is only known here: auth middleware runs downstream of this one (inside next()), so
  // `all-admins` mode cannot skip tracing non-admins up front without reordering middleware or
  // parsing the session twice. Tracing is cheap passthrough; the panel/headers are still gated.
  const user = c.get('user') as { role?: string } | undefined
  if (user?.role !== 'admin') return

  const totalMs = trace.now()
  const analysis = analyze(trace, state.settings, totalMs)
  if (state.settings.serverTimingHeader) c.header('Server-Timing', serverTimingValue(analysis))

  const res = c.res
  const ct = res.headers.get('content-type') ?? ''
  const status = res.status
  if (!ct.includes('text/html') || (status >= 300 && status < 400) || c.req.header('HX-Request')) return

  const body = await res.text()
  const i = body.lastIndexOf('</body>')
  const out = i === -1 ? body : body.slice(0, i) + renderTracePanel(trace, analysis, state.settings) + body.slice(i)
  const headers = new Headers(res.headers)
  headers.delete('content-length')
  // Hono's c.res setter re-copies old headers (incl. stale content-length); clear first.
  c.res = undefined as any
  c.res = new Response(out, { status, headers })
}

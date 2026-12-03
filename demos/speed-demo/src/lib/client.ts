import { createClient } from '@sonicjs-cms/sdk'
import { mockFetch } from './mock-data'

const CMS_URL = import.meta.env['VITE_CMS_URL'] as string | undefined
export const API_KEY = import.meta.env['VITE_API_KEY'] as string | undefined

const useMock = !CMS_URL

/** Base URL both SDK clients (and the Tests page) talk to. */
export const SONIC_URL = (CMS_URL ?? 'https://speed-backend.sonicjs.com').replace(/\/$/, '')

export const sonic = createClient({
  url: SONIC_URL,
  apiKey: API_KEY,
  fetch: useMock ? (mockFetch as typeof fetch) : undefined,
})

/** Client that sends Cache-Control: no-cache to bypass the edge cache and hit origin/DB. */
export const sonicOrigin = createClient({
  url: SONIC_URL,
  apiKey: API_KEY,
  headers: { 'Cache-Control': 'no-cache' },
})

export { useMock }

import type { Context } from 'hono'

/**
 * Origin for links we email or hand out. Never the Origin header: it's attacker-controlled.
 * Behind a proxy that doesn't pin Host, set BETTER_AUTH_URL.
 */
export function siteOrigin(c: Context): string {
  const configured = (c.env as { BETTER_AUTH_URL?: string } | undefined)?.BETTER_AUTH_URL
  if (configured) {
    try {
      const url = new URL(configured)
      if (url.protocol === 'https:' || url.protocol === 'http:') return url.origin
    } catch {
      // Misconfigured: fall back to the request URL.
    }
  }
  return new URL(c.req.url).origin
}

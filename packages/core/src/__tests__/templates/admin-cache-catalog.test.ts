import { describe, it, expect } from 'vitest'
import { renderCacheDashboard, type CacheDashboardData } from '../../templates/pages/admin-cache.template'

function dashboard(entry: { collection: string; path: string; queryString: string }): CacheDashboardData {
  return {
    stats: {},
    totals: { hits: 0, misses: 0, requests: 0, hitRate: '0', memorySize: 0, entryCount: 0 },
    namespaces: [],
    collections: [],
    catalog: {
      entries: [{ cacheKey: 'k', hits: 1, misses: 0, staleServes: 0, lastSeen: Date.now(), firstSeen: Date.now(), ...entry }],
      stats: { totalEntries: 1, totalHits: 1, totalMisses: 0, totalStale: 0, collections: [entry.collection] },
      swrPending: 0,
    },
  }
}

describe('Cache dashboard URL catalog', () => {
  it('escapes the request path, query string and collection', () => {
    const html = renderCacheDashboard(dashboard({
      collection: 'faq<i>',
      path: '/api/faqs',
      queryString: 'q="><img src=x onerror=alert(1)>',
    }))

    expect(html).not.toContain('<img src=x')
    expect(html).not.toContain('faq<i>')
    expect(html).toContain('q=&quot;&gt;&lt;img src=x onerror=alert(1)&gt;')
    expect(html).toContain('faq&lt;i&gt;')
  })
})

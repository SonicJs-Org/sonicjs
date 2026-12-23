import { test, expect } from './fixtures'

// Regression coverage for the bootstrap read-path skip: the collection list
// and anonymous collection-content reads no longer wait for the cold-isolate bootstrap, but the in-memory collection
// registry is populated from code config first. If that population regresses,
// the list comes back empty (and collection content 404s) on a cold isolate —
// these assertions pin the non-empty contract. The skip itself (no KV/D1
// bootstrap work) is covered by the unit tests in
// packages/core/src/__tests__/middleware/bootstrap-collection-read-skip.test.ts,
// since an e2e server cannot be forced back to a cold isolate per request.
test.describe('Collection reads without bootstrap @api', () => {
  test('GET /api/collections returns the code-defined collections', async ({ request }) => {
    const response = await request.get('/api/collections')
    expect(response.ok()).toBeTruthy()

    const body = await response.json()
    expect(Array.isArray(body.data)).toBe(true)
    expect(body.data.length).toBeGreaterThan(0)
    expect(body.meta.count).toBe(body.data.length)
  })

  test('GET /api/collections/:collection/content resolves a listed collection', async ({ request }) => {
    const list = await (await request.get('/api/collections')).json()
    const first = list.data[0]
    expect(first).toBeTruthy()

    const response = await request.get(`/api/collections/${first.id}/content`)
    expect(response.ok()).toBeTruthy()

    const body = await response.json()
    expect(Array.isArray(body.data)).toBe(true)
  })

  test('GET /api/collections/:collection/content 404s for an unknown collection', async ({ request }) => {
    const response = await request.get('/api/collections/no-such-collection/content')
    expect(response.status()).toBe(404)
  })
})

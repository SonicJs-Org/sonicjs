import { test, expect } from './fixtures';

/**
 * API_SERVER_TIMING cold-start diagnostics (query-trace plugin, services/api-timing.ts).
 *
 * The feature is an opt-in wrangler var, so the E2E preview runs with it OFF — these specs pin the
 * default contract every deployment gets: no timing headers on API responses, while the public-API
 * CORS policy still exposes `Server-Timing` so a deployment that turns it on is readable
 * cross-origin. If a target deployment does have it ON, the header is validated instead of skipped:
 * aggregates only, never SQL.
 */
test.describe('API Server-Timing diagnostics @api', () => {
  test('public GET exposes Server-Timing via CORS (cross-origin readable when enabled)', async ({ request }) => {
    const response = await request.get('/api/collections', {
      headers: { Origin: 'https://example.com' },
    });
    expect(response.ok()).toBeTruthy();
    const expose = (response.headers()['access-control-expose-headers'] ?? '').toLowerCase();
    expect(expose).toContain('server-timing');
    expect(expose).toContain('x-cache-source');
  });

  test('timing headers are absent by default, or aggregate-only when the deployment opted in', async ({ request }) => {
    const response = await request.get('/api/collections');
    expect(response.ok()).toBeTruthy();
    const timing = response.headers()['server-timing'];

    if (!timing) {
      // Default deployments (API_SERVER_TIMING unset): nothing added.
      expect(response.headers()['timing-allow-origin']).toBeUndefined();
      return;
    }

    // Opted-in deployment: aggregates only.
    expect(timing).toMatch(/isolate;desc="(cold|warm #\d+ age \d+s)"/);
    expect(timing).toMatch(/total;dur=[\d.]+/);
    expect(timing).toMatch(/d1;dur=[\d.]+;desc="\d+ q"/);
    expect(timing).not.toMatch(/select|insert|update|from |where /i);
    expect(response.headers()['timing-allow-origin']).toBe('*');
  });

  test('writes never carry timing headers', async ({ request }) => {
    // Unauthenticated write: rejected, but must not leak timing either way.
    const response = await request.post('/api/collections', { data: {} });
    expect(response.status()).toBeGreaterThanOrEqual(400);
    expect(response.headers()['server-timing']).toBeUndefined();
    expect(response.headers()['timing-allow-origin']).toBeUndefined();
  });
});

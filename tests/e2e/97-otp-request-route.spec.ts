import { test, expect } from './fixtures';

/**
 * `/auth/otp/*` routes regression tests.
 *
 * The otp-login plugin reads its settings from the `documents` table
 * (type_id='plugin', slug='otp-login') and writes codes to `otp_codes`, which
 * migration 0005 creates. On a fresh DB before the fix, the unguarded settings
 * read 500'd with `no such table: plugins`. These specs guard against
 * regressing to that state: the request must fall back to defaults (200), not
 * throw.
 */

function uniqueEmail(prefix: string): string {
  return `${prefix}.${Date.now()}.${Math.random().toString(36).substring(7)}@test.sonicjs.com`;
}

const JSON_HEADERS = {
  'Content-Type': 'application/json',
};

test.describe('OTP Routes (documents settings + otp_codes table) @smoke @auth', () => {
  test.describe('POST /auth/otp/request', () => {
    test('returns 200 (not 500) for an unknown email', async ({ request }) => {
      const response = await request.post('/auth/otp/request', {
        headers: JSON_HEADERS,
        data: { email: uniqueEmail('otp-unknown') }
      });

      expect(response.status()).toBe(200);
      const data = await response.json();
      // Success message, not an error 500
      expect(data.error).toBeUndefined();
      expect(data.message).toBeTruthy();
    });

    test('returns 200 for a known admin email', async ({ request }) => {
      const response = await request.post('/auth/otp/request', {
        headers: JSON_HEADERS,
        data: { email: 'admin@sonicjs.com' }
      });

      expect(response.status()).toBe(200);
      const data = await response.json();
      expect(data.error).toBeUndefined();
      expect(data.message).toBeTruthy();
    });

    test('rejects invalid email with 400', async ({ request }) => {
      const response = await request.post('/auth/otp/request', {
        headers: JSON_HEADERS,
        data: { email: 'not-an-email' }
      });

      expect(response.status()).toBe(400);
    });
  });

  test.describe('POST /auth/otp/verify', () => {
    test('returns a controlled 4xx for a wrong code (not a 500)', async ({ request }) => {
      const response = await request.post('/auth/otp/verify', {
        headers: JSON_HEADERS,
        data: { email: uniqueEmail('otp-verify-bad'), code: '000000' }
      });

      expect(response.status()).toBeGreaterThanOrEqual(400);
      expect(response.status()).toBeLessThan(500);
    });

    test('refuses the right code after three wrong guesses @lock-auth-registration', async ({ request, resourceId }) => {
      const email = `otp-guess-${resourceId}@test.sonicjs.com`.toLowerCase();
      const post = (path: string, data: object) => request.post(path, { headers: JSON_HEADERS, data });
      const signUp = await post('/auth/sign-up/email', { email, password: 'OtpGuess17!xyz', name: 'OTP Guess' });
      expect(signUp.status(), await signUp.text()).toBe(200);

      // The answer holds the code in development only, which is how these specs run.
      const newCode = async () => (await (await post('/auth/otp/request', { email })).json()).dev_code as string;
      const verify = async (code: string) => (await post('/auth/otp/verify', { email, code })).status();
      const code = await newCode();
      expect(code).toMatch(/^\d{6}$/);
      const wrong = code === '000000' ? '000001' : '000000';
      for (let i = 0; i < 3; i++) expect(await verify(wrong)).toBe(401);
      expect(await verify(code)).toBe(401);

      expect(await verify(await newCode())).toBe(200);
    });

    test('rejects invalid email with 400', async ({ request }) => {
      const response = await request.post('/auth/otp/verify', {
        headers: JSON_HEADERS,
        data: { email: 'not-an-email', code: '123456' }
      });

      expect(response.status()).toBe(400);
    });
  });

  test("Better Auth's emailed codes are limited per address", async ({ request, resourceId }) => {
    const email = `otp-limit-${resourceId}@test.sonicjs.com`.toLowerCase();
    const send = async () => (await request.post('/auth/email-otp/send-verification-otp', {
      headers: JSON_HEADERS,
      data: { email, type: 'sign-in' }
    })).status();
    for (let i = 0; i < 5; i++) expect(await send()).toBe(200);
    expect(await send()).toBe(429);
  });
});

/**
 * OTP Service
 * Handles OTP code generation, verification, and management
 */

import type { D1Database } from '@cloudflare/workers-types'

export interface OTPSettings {
  codeLength: number
  codeExpiryMinutes: number
  maxAttempts: number
  rateLimitPerHour: number
  allowNewUserRegistration: boolean
  logoUrl?: string
  logoWidth?: number
  logoBorderWidth?: number
  logoBorderColor?: string
  loginUrl?: string
  loginButtonText?: string
}

export interface OTPCode {
  id: string
  user_email: string
  code: string
  expires_at: number
  used: number
  used_at: number | null
  ip_address: string | null
  user_agent: string | null
  attempts: number
  created_at: number
}

export class OTPService {
  constructor(private db: D1Database) {}

  /**
   * Generate a secure random OTP code
   */
  generateCode(length: number = 6): string {
    const digits = '0123456789'
    let code = ''

    for (let i = 0; i < length; i++) {
      const randomValues = new Uint8Array(1)
      crypto.getRandomValues(randomValues)
      const randomValue = randomValues[0] ?? 0
      code += digits[randomValue % digits.length]
    }

    return code
  }

  /**
   * Create and store a new OTP code, or null when the hourly limit is reached. Checked in the INSERT too:
   * requests sent at the same time all pass checkRateLimit, and every extra code is another chance to guess.
   */
  async createOTPCode(
    email: string,
    settings: OTPSettings,
    ipAddress?: string,
    userAgent?: string
  ): Promise<OTPCode | null> {
    const code = this.generateCode(settings.codeLength)
    const id = crypto.randomUUID()
    const now = Date.now()
    const expiresAt = now + (settings.codeExpiryMinutes * 60 * 1000)

    const otpCode: OTPCode = {
      id,
      user_email: email.toLowerCase(),
      code,
      expires_at: expiresAt,
      used: 0,
      used_at: null,
      ip_address: ipAddress || null,
      user_agent: userAgent || null,
      attempts: 0,
      created_at: now
    }

    const stored = await this.db.prepare(`
      INSERT INTO otp_codes (
        id, user_email, code, expires_at, used, used_at,
        ip_address, user_agent, attempts, created_at
      ) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
      WHERE (SELECT COUNT(*) FROM otp_codes WHERE user_email = ? AND created_at > ?) < ?
    `).bind(
      otpCode.id,
      otpCode.user_email,
      otpCode.code,
      otpCode.expires_at,
      otpCode.used,
      otpCode.used_at,
      otpCode.ip_address,
      otpCode.user_agent,
      otpCode.attempts,
      otpCode.created_at,
      otpCode.user_email,
      now - 60 * 60 * 1000,
      settings.rateLimitPerHour
    ).run()

    return stored.meta?.changes === 0 ? null : otpCode
  }

  /**
   * Verify an OTP code. Every guess counts against each of the email's open codes, in the same statement
   * that checks it, so guesses sent at the same time can't get past `maxAttempts`. The error is always the
   * same: another one would tell a caller that the email has a code, and so an account.
   */
  async verifyCode(
    email: string,
    code: string,
    settings: OTPSettings
  ): Promise<{ valid: boolean; error?: string }> {
    const now = Date.now()
    const normalizedEmail = email.toLowerCase()
    // One matching code is used up; signing in ends the others. Those expire rather than count as used,
    // because the statistics count used codes as sign-ins.
    const { results } = await this.db.prepare(`
      UPDATE otp_codes
      SET attempts = attempts + 1,
        used = otp_codes.id IS hit.id,
        used_at = CASE WHEN otp_codes.id = hit.id THEN ? END,
        expires_at = CASE WHEN otp_codes.id <> hit.id THEN ? ELSE expires_at END
      FROM (SELECT (
        SELECT id FROM otp_codes
        WHERE user_email = ? AND code = ? AND used = 0 AND expires_at >= ? AND attempts < ?
        LIMIT 1
      ) AS id) AS hit
      WHERE user_email = ? AND used = 0 AND expires_at >= ? AND attempts < ?
      RETURNING used
    `).bind(
      now, now - 1,
      normalizedEmail, code, now, settings.maxAttempts,
      normalizedEmail, now, settings.maxAttempts
    ).all<{ used: number }>()
    if (!results.some((row) => row.used === 1)) return { valid: false, error: 'Invalid or expired code' }
    return { valid: true }
  }

  /**
   * Check rate limiting
   */
  async checkRateLimit(email: string, settings: OTPSettings): Promise<boolean> {
    const normalizedEmail = email.toLowerCase()
    const oneHourAgo = Date.now() - (60 * 60 * 1000)

    const result = await this.db.prepare(`
      SELECT COUNT(*) as count
      FROM otp_codes
      WHERE user_email = ? AND created_at > ?
    `).bind(normalizedEmail, oneHourAgo).first() as { count: number } | null

    const count = result?.count || 0
    return count < settings.rateLimitPerHour
  }

  /**
   * Get recent OTP requests for activity log
   */
  async getRecentRequests(limit: number = 50): Promise<OTPCode[]> {
    const result = await this.db.prepare(`
      SELECT * FROM otp_codes
      ORDER BY created_at DESC
      LIMIT ?
    `).bind(limit).all()

    const rows = (result.results || []) as Record<string, unknown>[]
    return rows.map(row => this.mapRowToOTP(row))
  }

  /**
   * Clean up expired codes (for maintenance). Codes from the last hour stay: the hourly limit counts them.
   */
  async cleanupExpiredCodes(): Promise<number> {
    const now = Date.now()

    const result = await this.db.prepare(`
      DELETE FROM otp_codes
      WHERE (expires_at < ? AND created_at < ?) OR (used = 1 AND used_at < ?)
    `).bind(now, now - 60 * 60 * 1000, now - (30 * 24 * 60 * 60 * 1000)).run() // Keep used codes for 30 days

    return result.meta.changes || 0
  }

  private mapRowToOTP(row: Record<string, unknown>): OTPCode {
    return {
      id: String(row.id),
      user_email: String(row.user_email),
      code: String(row.code),
      expires_at: Number(row.expires_at ?? Date.now()),
      used: Number(row.used ?? 0),
      used_at: row.used_at === null || row.used_at === undefined ? null : Number(row.used_at),
      ip_address: typeof row.ip_address === 'string' ? row.ip_address : null,
      user_agent: typeof row.user_agent === 'string' ? row.user_agent : null,
      attempts: Number(row.attempts ?? 0),
      created_at: Number(row.created_at ?? Date.now())
    }
  }

  /**
   * Get OTP statistics
   */
  async getStats(days: number = 7): Promise<{
    total: number
    successful: number
    failed: number
    expired: number
  }> {
    const since = Date.now() - (days * 24 * 60 * 60 * 1000)

    const stats = await this.db.prepare(`
      SELECT
        COUNT(*) as total,
        SUM(CASE WHEN used = 1 THEN 1 ELSE 0 END) as successful,
        SUM(CASE WHEN attempts >= 3 AND used = 0 THEN 1 ELSE 0 END) as failed,
        SUM(CASE WHEN expires_at < ? AND used = 0 THEN 1 ELSE 0 END) as expired
      FROM otp_codes
      WHERE created_at > ? AND code <> '' -- '' counts Better Auth's emailed codes
    `).bind(Date.now(), since).first() as any

    return {
      total: stats?.total || 0,
      successful: stats?.successful || 0,
      failed: stats?.failed || 0,
      expired: stats?.expired || 0
    }
  }
}

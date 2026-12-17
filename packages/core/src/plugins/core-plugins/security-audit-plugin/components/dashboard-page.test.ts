import { describe, it, expect } from 'vitest'
import { renderSecurityDashboard } from './dashboard-page'
import type { SecurityEvent } from '../types'

function baseStats() {
  return {
    totalEvents: 0,
    failedLogins24h: 0,
    failedLoginsTrend: 0,
    activeLockouts: 0,
    flaggedIPs: 0,
    eventsByType: {},
    eventsBySeverity: {}
  }
}

describe('renderSecurityDashboard XSS protection', () => {
  const payload = '<script>alert(1)</script>'

  it('escapes malicious top IP fields', () => {
    const html = renderSecurityDashboard({
      stats: baseStats(),
      topIPs: [{ ipAddress: payload, countryCode: payload, failedAttempts: 1, lastSeen: Date.now(), locked: false }],
      hourlyTrend: [],
      recentCritical: []
    })
    expect(html).not.toContain(payload)
  })

  it('escapes malicious recent critical event fields', () => {
    const event = {
      id: 'evt_1',
      eventType: 'suspicious_activity',
      severity: 'critical',
      createdAt: Date.now(),
      blocked: false,
      email: payload,
      ipAddress: payload
    } as unknown as SecurityEvent

    const html = renderSecurityDashboard({
      stats: baseStats(),
      topIPs: [],
      hourlyTrend: [],
      recentCritical: [event]
    })
    expect(html).not.toContain(payload)
  })
})

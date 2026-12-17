import { describe, it, expect } from 'vitest'
import { renderEventLogPage } from './event-log-page'
import type { SecurityEvent } from '../types'

function baseEvent(overrides: Partial<SecurityEvent> = {}): SecurityEvent {
  return {
    id: 'evt_12345678abcdef',
    eventType: 'login_failure',
    severity: 'warning',
    createdAt: Date.now(),
    blocked: false,
    ...overrides
  } as SecurityEvent
}

describe('renderEventLogPage XSS protection', () => {
  const payload = '<script>alert(1)</script>'

  it('escapes a malicious User-Agent header', () => {
    const html = renderEventLogPage({
      events: [baseEvent({ userAgent: payload })],
      pagination: { currentPage: 1, totalPages: 1, totalItems: 1, itemsPerPage: 25, startItem: 1, endItem: 1 },
      filters: {}
    })
    expect(html).not.toContain(payload)
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;')
  })

  it('escapes a malicious email field', () => {
    const html = renderEventLogPage({
      events: [baseEvent({ email: payload })],
      pagination: { currentPage: 1, totalPages: 1, totalItems: 1, itemsPerPage: 25, startItem: 1, endItem: 1 },
      filters: {}
    })
    expect(html).not.toContain(payload)
  })

  it('escapes other user-controlled event fields', () => {
    const html = renderEventLogPage({
      events: [baseEvent({ ipAddress: payload, countryCode: payload, requestPath: payload, fingerprint: payload })],
      pagination: { currentPage: 1, totalPages: 1, totalItems: 1, itemsPerPage: 25, startItem: 1, endItem: 1 },
      filters: {}
    })
    expect(html).not.toContain(payload)
  })

  it('escapes reflected filter values (email/ip)', () => {
    const html = renderEventLogPage({
      events: [],
      pagination: { currentPage: 1, totalPages: 1, totalItems: 0, itemsPerPage: 25, startItem: 0, endItem: 0 },
      filters: { email: `"><img src=x onerror=${payload}>`, ipAddress: payload }
    })
    expect(html).not.toContain(payload)
  })

  it('escapes injected JSON details content', () => {
    const html = renderEventLogPage({
      events: [baseEvent({ details: { note: payload } })],
      pagination: { currentPage: 1, totalPages: 1, totalItems: 1, itemsPerPage: 25, startItem: 1, endItem: 1 },
      filters: {}
    })
    expect(html).not.toContain(payload)
  })
})

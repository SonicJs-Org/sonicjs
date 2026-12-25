import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { createTestD1 } from '../utils/d1-sqlite'
import {
  claimFtsReconcile,
  completeFtsReconcile,
  getFtsReconcileState,
  retryFtsReconcile,
  scheduleFtsReconcile,
} from '../../services/fts-reconcile-state'

const VERSION = '3.0.1'
const HOST = 'example.test'

let db
beforeEach(() => {
  db = createTestD1()
})
afterEach(() => db.close())

const stateRow = () =>
  db.raw
    .prepare('SELECT * FROM documents_fts_reconcile_state WHERE version = ? AND host = ?')
    .get(VERSION, HOST)

describe('durable D1 FTS reconciliation state', () => {
  it('schedules a due deadline once and never resets it', async () => {
    await scheduleFtsReconcile(db, VERSION, HOST, 1_000, 100)
    const first = stateRow()
    expect(first).toMatchObject({ status: 'due', due_at: 1_000, claim_token: null, claim_until: null })
    expect(await getFtsReconcileState(db, VERSION, HOST)).toMatchObject({
      status: 'due',
      due_at: 1_000,
      claim_until: null,
    })

    // A repeated schedule (e.g. a later isolate/request) must keep the pending deadline.
    await scheduleFtsReconcile(db, VERSION, HOST, 9_999, 900)
    expect(stateRow()).toMatchObject({ status: 'due', due_at: 1_000, updated_at: 100 })
  })

  it('does not claim before the due deadline and atomically awards a due claim to one runner', async () => {
    await scheduleFtsReconcile(db, VERSION, HOST, 1_000, 100)
    expect(await claimFtsReconcile(db, VERSION, HOST, 'early', 999, 2_999)).toBe(false)

    const first = await claimFtsReconcile(db, VERSION, HOST, 'token-1', 1_000, 2_000)
    const second = await claimFtsReconcile(db, VERSION, HOST, 'token-2', 1_000, 2_000)
    expect(first).toBe(true)
    expect(second).toBe(false)
    expect(stateRow()).toMatchObject({
      status: 'running',
      claim_token: 'token-1',
      claim_until: 2_000,
    })
  })

  it('reclaims an expired running claim but not a live one', async () => {
    await scheduleFtsReconcile(db, VERSION, HOST, 1_000, 100)
    expect(await claimFtsReconcile(db, VERSION, HOST, 'dead-runner', 1_000, 2_000)).toBe(true)
    expect(await claimFtsReconcile(db, VERSION, HOST, 'still-live', 1_999, 2_999)).toBe(false)
    expect(await claimFtsReconcile(db, VERSION, HOST, 'replacement', 2_000, 3_000)).toBe(true)
    expect(stateRow()).toMatchObject({
      status: 'running',
      claim_token: 'replacement',
      claim_until: 3_000,
    })
  })

  it('marks done only for the current claim owner and never runs again after done', async () => {
    await scheduleFtsReconcile(db, VERSION, HOST, 1_000, 100)
    expect(await claimFtsReconcile(db, VERSION, HOST, 'old-owner', 1_000, 2_000)).toBe(true)
    expect(await claimFtsReconcile(db, VERSION, HOST, 'new-owner', 2_000, 3_000)).toBe(true)

    // The expired runner finishing late must not overwrite the replacement's state.
    expect(await completeFtsReconcile(db, VERSION, HOST, 'old-owner', 2_500)).toBe(false)
    expect(stateRow()).toMatchObject({ status: 'running', claim_token: 'new-owner' })

    expect(await completeFtsReconcile(db, VERSION, HOST, 'new-owner', 2_500)).toBe(true)
    expect(stateRow()).toMatchObject({
      status: 'done',
      due_at: null,
      claim_token: null,
      claim_until: null,
    })
    expect(await getFtsReconcileState(db, VERSION, HOST)).toEqual({
      status: 'done',
      due_at: null,
      claim_until: null,
    })
    expect(await claimFtsReconcile(db, VERSION, HOST, 'late', 10_000, 11_000)).toBe(false)
  })

  it('returns a failed run to due with a durable retry deadline and ownership check', async () => {
    await scheduleFtsReconcile(db, VERSION, HOST, 1_000, 100)
    expect(await claimFtsReconcile(db, VERSION, HOST, 'owner', 1_000, 2_000)).toBe(true)

    expect(await retryFtsReconcile(db, VERSION, HOST, 'other', 5_000, 1_500)).toBe(false)
    expect(await retryFtsReconcile(db, VERSION, HOST, 'owner', 5_000, 1_500)).toBe(true)
    expect(stateRow()).toMatchObject({
      status: 'due',
      due_at: 5_000,
      claim_token: null,
      claim_until: null,
    })

    // Retry deadline survives repeated scheduling and blocks early claims.
    await scheduleFtsReconcile(db, VERSION, HOST, 99_000, 1_600)
    expect(await claimFtsReconcile(db, VERSION, HOST, 'early', 4_999, 8_000)).toBe(false)
    expect(await claimFtsReconcile(db, VERSION, HOST, 'retry-owner', 5_000, 8_000)).toBe(true)
    expect(await completeFtsReconcile(db, VERSION, HOST, 'retry-owner', 5_100)).toBe(true)
  })

  it('keys state independently by version and host', async () => {
    await scheduleFtsReconcile(db, VERSION, HOST, 1_000, 100)
    expect(await getFtsReconcileState(db, '9.9.9', HOST)).toBeNull()
    expect(await getFtsReconcileState(db, VERSION, 'other.test')).toBeNull()

    await scheduleFtsReconcile(db, VERSION, 'other.test', 2_000, 100)
    expect(await claimFtsReconcile(db, VERSION, HOST, 'host-a', 1_000, 2_000)).toBe(true)
    expect(await claimFtsReconcile(db, VERSION, 'other.test', 'host-b', 2_000, 3_000)).toBe(true)
  })
})

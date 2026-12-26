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
const DEPLOYMENT = 'deployment-a'

let db
beforeEach(() => {
  db = createTestD1()
})
afterEach(() => db.close())

const stateRow = () =>
  db.raw
    .prepare('SELECT * FROM documents_fts_reconcile_state WHERE version = ?')
    .get(VERSION)

describe('durable D1 FTS reconciliation state', () => {
  it('schedules a due deadline once and never resets it for the same deployment', async () => {
    await scheduleFtsReconcile(db, VERSION, DEPLOYMENT, 1_000, 100)
    const first = stateRow()
    expect(first).toMatchObject({
      deployment_id: DEPLOYMENT,
      status: 'due',
      due_at: 1_000,
      claim_token: null,
      claim_until: null,
    })
    expect(await getFtsReconcileState(db, VERSION)).toMatchObject({
      deployment_id: DEPLOYMENT,
      status: 'due',
      due_at: 1_000,
      claim_until: null,
    })

    // A repeated schedule (e.g. a later isolate/request) must keep the pending deadline.
    await scheduleFtsReconcile(db, VERSION, DEPLOYMENT, 9_999, 900)
    expect(stateRow()).toMatchObject({ status: 'due', due_at: 1_000, updated_at: 100 })
  })

  it('resets an existing row to due when a new deployment identity is observed', async () => {
    await scheduleFtsReconcile(db, VERSION, DEPLOYMENT, 1_000, 100)
    await claimFtsReconcile(db, VERSION, 'old-claim', 1_000, 2_000)
    expect(stateRow()).toMatchObject({ status: 'running', deployment_id: DEPLOYMENT })

    await scheduleFtsReconcile(db, VERSION, 'deployment-b', 5_000, 3_000)
    expect(stateRow()).toMatchObject({
      deployment_id: 'deployment-b',
      status: 'due',
      due_at: 5_000,
      claim_token: null,
      claim_until: null,
      updated_at: 3_000,
    })
  })

  it('does not claim before the due deadline and atomically awards a due claim to one runner', async () => {
    await scheduleFtsReconcile(db, VERSION, DEPLOYMENT, 1_000, 100)
    expect(await claimFtsReconcile(db, VERSION, 'early', 999, 2_999)).toBe(false)

    const first = await claimFtsReconcile(db, VERSION, 'token-1', 1_000, 2_000)
    const second = await claimFtsReconcile(db, VERSION, 'token-2', 1_000, 2_000)
    expect(first).toBe(true)
    expect(second).toBe(false)
    expect(stateRow()).toMatchObject({
      status: 'running',
      claim_token: 'token-1',
      claim_until: 2_000,
    })
  })

  it('reclaims an expired running claim but not a live one', async () => {
    await scheduleFtsReconcile(db, VERSION, DEPLOYMENT, 1_000, 100)
    expect(await claimFtsReconcile(db, VERSION, 'dead-runner', 1_000, 2_000)).toBe(true)
    expect(await claimFtsReconcile(db, VERSION, 'still-live', 1_999, 2_999)).toBe(false)
    expect(await claimFtsReconcile(db, VERSION, 'replacement', 2_000, 3_000)).toBe(true)
    expect(stateRow()).toMatchObject({
      status: 'running',
      claim_token: 'replacement',
      claim_until: 3_000,
    })
  })

  it('marks done only for the current claim owner and re-arms after the cooldown', async () => {
    await scheduleFtsReconcile(db, VERSION, DEPLOYMENT, 1_000, 100)
    expect(await claimFtsReconcile(db, VERSION, 'old-owner', 1_000, 2_000)).toBe(true)
    expect(await claimFtsReconcile(db, VERSION, 'new-owner', 2_000, 3_000)).toBe(true)

    // The expired runner finishing late must not overwrite the replacement's state.
    expect(await completeFtsReconcile(db, VERSION, 'old-owner', 2_500, 100_000)).toBe(false)
    expect(stateRow()).toMatchObject({ status: 'running', claim_token: 'new-owner' })

    expect(await completeFtsReconcile(db, VERSION, 'new-owner', 2_500, 100_000)).toBe(true)
    expect(stateRow()).toMatchObject({
      status: 'done',
      due_at: 100_000,
      claim_token: null,
      claim_until: null,
    })
    expect(await getFtsReconcileState(db, VERSION)).toEqual({
      deployment_id: DEPLOYMENT,
      status: 'done',
      due_at: 100_000,
      claim_until: null,
    })
    // Completed runs stay suppressed until the re-arm deadline...
    expect(await claimFtsReconcile(db, VERSION, 'late', 99_999, 101_000)).toBe(false)
    // ...then become claimable again so later rollouts at the same version are not suppressed.
    expect(await claimFtsReconcile(db, VERSION, 'rearmed', 100_000, 101_000)).toBe(true)
  })

  it('keeps a deployment-identified run done when no rearm deadline is set', async () => {
    await scheduleFtsReconcile(db, VERSION, DEPLOYMENT, 1_000, 100)
    expect(await claimFtsReconcile(db, VERSION, 'owner', 1_000, 2_000)).toBe(true)
    expect(await completeFtsReconcile(db, VERSION, 'owner', 2_500, null)).toBe(true)
    expect(stateRow()).toMatchObject({
      status: 'done',
      due_at: null,
      claim_token: null,
      claim_until: null,
    })
    expect(await getFtsReconcileState(db, VERSION)).toEqual({
      deployment_id: DEPLOYMENT,
      status: 'done',
      due_at: null,
      claim_until: null,
    })
    // A later rollout with a new deployment identity resets the row to due; the same deployment
    // stays suppressed even far in the future.
    expect(await claimFtsReconcile(db, VERSION, 'later', Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER)).toBe(false)
    await scheduleFtsReconcile(db, VERSION, 'deployment-b', 3_000, 2_600)
    expect(await claimFtsReconcile(db, VERSION, 'new-deploy', 3_000, 4_000)).toBe(true)
  })

  it('returns a failed run to due with a durable retry deadline and ownership check', async () => {
    await scheduleFtsReconcile(db, VERSION, DEPLOYMENT, 1_000, 100)
    expect(await claimFtsReconcile(db, VERSION, 'owner', 1_000, 2_000)).toBe(true)

    expect(await retryFtsReconcile(db, VERSION, 'other', 5_000, 1_500)).toBe(false)
    expect(await retryFtsReconcile(db, VERSION, 'owner', 5_000, 1_500)).toBe(true)
    expect(stateRow()).toMatchObject({
      status: 'due',
      due_at: 5_000,
      claim_token: null,
      claim_until: null,
    })

    // Retry deadline survives repeated scheduling and blocks early claims.
    await scheduleFtsReconcile(db, VERSION, DEPLOYMENT, 99_000, 1_600)
    expect(await claimFtsReconcile(db, VERSION, 'early', 4_999, 8_000)).toBe(false)
    expect(await claimFtsReconcile(db, VERSION, 'retry-owner', 5_000, 8_000)).toBe(true)
    expect(await completeFtsReconcile(db, VERSION, 'retry-owner', 5_100, 100_000)).toBe(true)
  })

  it('keys state by core version only, independent of request host', async () => {
    await scheduleFtsReconcile(db, VERSION, DEPLOYMENT, 1_000, 100)
    expect(await getFtsReconcileState(db, '9.9.9')).toBeNull()
    expect(db.raw.prepare('SELECT COUNT(*) AS n FROM documents_fts_reconcile_state').get().n).toBe(1)

    // Another version has its own state row; the schema has no host column at all.
    await scheduleFtsReconcile(db, '9.9.9', DEPLOYMENT, 2_000, 100)
    expect(await claimFtsReconcile(db, '9.9.9', 'other-version', 2_000, 3_000)).toBe(true)
    expect(await claimFtsReconcile(db, VERSION, 'this-version', 1_000, 2_000)).toBe(true)
    const columns = db.raw.prepare("SELECT name FROM pragma_table_info('documents_fts_reconcile_state')").all()
    expect(columns.map((c: { name: string }) => c.name)).not.toContain('host')
  })
})

/**
 * Migration Service Tests
 */

import { describe, it, expect, beforeEach, vi } from 'vitest'
import { MigrationService } from './migrations'

// Mock D1Database with configurable responses
function createMockDb(options: {
  appliedMigrations?: Array<{ name: string; applied_at: string }>;
  existingTables?: string[];
  existingColumns?: Array<{ table: string; column: string }>;
} = {}) {
  const {
    appliedMigrations = [],
    existingTables = [],
    existingColumns = []
  } = options

  const mockRun = vi.fn().mockResolvedValue({ success: true })
  const mockFirst = vi.fn()
  const mockAll = vi.fn()
  const mockBind = vi.fn()

  // Track queries to respond appropriately
  let lastQuery = ''

  const chainable = {
    bind: (...args: any[]) => {
      mockBind(...args)
      // For table existence checks
      if (lastQuery.includes('sqlite_master')) {
        const tableName = args[0]
        return {
          first: vi.fn().mockResolvedValue(
            existingTables.includes(tableName) ? { name: tableName } : null
          ),
          all: mockAll,
          run: mockRun,
          bind: chainable.bind
        }
      }
      // For column existence checks
      if (lastQuery.includes('pragma_table_info')) {
        const [table, column] = args
        const exists = existingColumns.some(c => c.table === table && c.column === column)
        return {
          first: vi.fn().mockResolvedValue(exists ? { name: column } : null),
          all: mockAll,
          run: mockRun,
          bind: chainable.bind
        }
      }
      // For D1 migration table queries
      if (lastQuery.includes('SELECT name, applied_at FROM d1_migrations')) {
        return {
          first: mockFirst,
          all: vi.fn().mockResolvedValue({ results: appliedMigrations }),
          run: mockRun,
          bind: chainable.bind
        }
      }
      return {
        first: mockFirst,
        all: mockAll,
        run: mockRun,
        bind: chainable.bind
      }
    },
    first: mockFirst,
    all: vi.fn().mockResolvedValue({ results: appliedMigrations }),
    run: mockRun
  }

  const mockPrepare = vi.fn((query: string) => {
    lastQuery = query
    // For SELECT from D1 migrations (applied migrations list)
    if (query.includes('SELECT name, applied_at FROM d1_migrations')) {
      return {
        all: vi.fn().mockResolvedValue({ results: appliedMigrations }),
        bind: chainable.bind,
        first: mockFirst,
        run: mockRun
      }
    }
    return chainable
  })

  return {
    prepare: mockPrepare,
    _mocks: { prepare: mockPrepare, bind: mockBind, first: mockFirst, all: mockAll, run: mockRun }
  }
}

describe('MigrationService', () => {
  describe('consolidated greenfield migrations', () => {
    it('exposes only the greenfield core migrations', async () => {
      const db = createMockDb({
        appliedMigrations: []
      })

      const service = new MigrationService(db as any)
      const migrations = await service.getAvailableMigrations()

      // The greenfield inventory. 0006 (auth_two_factor lockout columns) and 0007
      // (auth_user.two_factor_required) are ALTERs rather than edits to 0001, because D1 tracks
      // applied migrations by filename — an edit to 0001 would reach greenfield installs only.
      // 0008 (documents_list_index), 0009 (documents_fts), 0010 (documents_fts_keys), and
      // 0011 (documents_fts_reconcile_state) and 0012 (documents_fts_cleanup_queue) are straight
      // new migrations.
      expect(migrations.map(m => m.id)).toEqual(['0001', '0002', '0003', '0004', '0005', '0006', '0007', '0008', '0009', '0010', '0011', '0012'])
      expect(migrations.find(m => m.id === '029')).toBeUndefined()
      expect(db._mocks.prepare).not.toHaveBeenCalledWith(expect.stringContaining('CREATE TABLE IF NOT EXISTS migrations'))
    })
  })

  describe('runPendingMigrations', () => {
    it('should direct callers to Wrangler instead of running migrations in-app', async () => {
      const db = createMockDb({
        appliedMigrations: [],
        existingTables: ['users', 'documents', 'document_types'],
        existingColumns: []
      })

      const service = new MigrationService(db as any)
      const result = await service.runPendingMigrations()

      expect(result).toHaveProperty('errors')
      expect(Array.isArray(result.errors)).toBe(true)
      expect(result.success).toBe(false)
      expect(result.message).toContain('wrangler d1 migrations apply')
      expect(db._mocks.prepare).not.toHaveBeenCalledWith(expect.stringContaining('CREATE TABLE IF NOT EXISTS migrations'))
    })

    it('should read applied migrations from d1_migrations', async () => {
      const db = createMockDb({
        appliedMigrations: [
          { name: '0001_core.sql', applied_at: '2026-01-01T00:00:00.000Z' },
          { name: '0002_documents.sql', applied_at: '2026-01-01T00:00:01.000Z' },
          { name: '0003_session_org.sql', applied_at: '2026-01-01T00:00:02.000Z' },
          { name: '0004_forms.sql', applied_at: '2026-01-01T00:00:03.000Z' },
          { name: '0005_otp_codes.sql', applied_at: '2026-01-01T00:00:04.000Z' },
          { name: '0006_two_factor_lockout.sql', applied_at: '2026-01-01T00:00:05.000Z' },
          { name: '0007_two_factor_required.sql', applied_at: '2026-01-01T00:00:06.000Z' },
          { name: '0008_documents_list_index.sql', applied_at: '2026-01-01T00:00:07.000Z' },
          { name: '0009_documents_fts.sql', applied_at: '2026-01-01T00:00:08.000Z' },
          { name: '0010_documents_fts_keys.sql', applied_at: '2026-01-01T00:00:09.000Z' },
          { name: '0011_documents_fts_reconcile_state.sql', applied_at: '2026-01-01T00:00:10.000Z' },
          { name: '0012_documents_fts_cleanup_queue.sql', applied_at: '2026-01-01T00:00:11.000Z' },
        ],
        existingTables: ['users', 'documents', 'document_types'],
        existingColumns: []
      })

      const service = new MigrationService(db as any)
      const status = await service.getMigrationStatus()

      expect(status.appliedMigrations).toBe(12)
      expect(status.pendingMigrations).toBe(0)
      expect(status.lastApplied).toBe('2026-01-01T00:00:11.000Z')
    })
  })
})

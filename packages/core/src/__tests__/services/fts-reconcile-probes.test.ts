import { describe, it, expect } from 'vitest'
import { MigrationService } from '../../services/migrations'

function probeDb(options: { failingQuery?: string } = {}) {
  return {
    prepare(sql: string) {
      let args: unknown[] = []
      const statement: any = {
        bind(...bound: unknown[]) {
          args = bound
          return statement
        },
        async first() {
          if (options.failingQuery && sql.includes(options.failingQuery)) {
            throw new Error('d1 probe failed')
          }
          if (sql.includes('sqlite_master')) {
            return { name: args[0] ?? 'documents_fts_cleanup_batches_delete_fts' }
          }
          if (sql.includes('pragma_table_info')) {
            return { name: args[1] }
          }
          return null
        },
        async run() {
          return { success: true, meta: { changes: 1 } }
        },
        async all() {
          return { results: [] }
        },
      }
      return statement
    },
  }
}

describe('FTS reconciliation schema probes', () => {
  it('returns without reconciling when the documents table is genuinely absent', async () => {
    const db = {
      prepare(sql: string) {
        return {
          bind() {
            return this
          },
          async first() {
            return sql.includes('sqlite_master') ? null : null
          },
          async run() {
            return { success: true, meta: { changes: 0 } }
          },
        }
      },
    }

    await expect(
      new MigrationService(db as any).reconcileFtsKeys(),
    ).resolves.toBeUndefined()
  })

  it('propagates table probe errors instead of treating them as an absent schema', async () => {
    const db = probeDb({ failingQuery: 'sqlite_master' })
    await expect(new MigrationService(db as any).reconcileFtsKeys()).rejects.toThrow('d1 probe failed')
  })

  it('propagates liveness column probe errors so bootstrap schedules a retry', async () => {
    const db = probeDb({ failingQuery: 'pragma_table_info' })
    await expect(new MigrationService(db as any).reconcileFtsKeys()).rejects.toThrow('d1 probe failed')
  })
})

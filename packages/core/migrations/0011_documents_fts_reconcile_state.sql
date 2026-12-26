-- Migration 0011: durable state for post-deploy FTS key reconciliation
--
-- The reconciliation after a rolling deploy needs a durable deadline, an atomic cross-isolate
-- claim, and ownership-checked completion. A tiny D1 row keyed by core version plus the
-- deployment identity provides all three without depending on KV being configured or on KV
-- TTL/write semantics. The row is keyed by version only (D1 is already database-scoped) so an
-- untrusted Host header cannot create unbounded rows. `deployment_id` records the observed
-- deployment identity so a later rollout at the same version can reset the state to due, and
-- completed runs re-arm on a schedule as a fallback when no deployment identity is available.

CREATE TABLE IF NOT EXISTS documents_fts_reconcile_state (
  version TEXT PRIMARY KEY,
  deployment_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'due' CHECK (status IN ('due', 'running', 'done')),
  due_at INTEGER,
  claim_token TEXT,
  claim_until INTEGER,
  updated_at INTEGER NOT NULL
);

-- Migration 0011: durable state for post-deploy FTS key reconciliation
--
-- The one-time reconciliation after a rolling deploy needs a durable deadline, an atomic
-- cross-isolate claim, and ownership-checked completion. A tiny D1 row keyed by version+host
-- provides all three without depending on KV being configured or on KV TTL/write semantics.

CREATE TABLE IF NOT EXISTS documents_fts_reconcile_state (
  version TEXT NOT NULL,
  host TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'due' CHECK (status IN ('due', 'running', 'done')),
  due_at INTEGER,
  claim_token TEXT,
  claim_until INTEGER,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (version, host)
);

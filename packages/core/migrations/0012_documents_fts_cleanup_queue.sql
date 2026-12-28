-- Migration 0012: atomic fallback cleanup queue for old-worker FTS rows
--
-- A pre-mapping worker can leave an unmapped row in documents_fts for a document_id. New write
-- paths queue unhealthy document_ids conditionally inside the same atomic batch as the document
-- mutation, then insert one batch marker. The marker trigger removes every queued document_id in
-- a single set-based documents_fts scan. Healthy writes insert no queue or marker rows, so they
-- never fall back to an unindexed documents_fts scan.

CREATE TABLE IF NOT EXISTS documents_fts_cleanup_queue (
  document_id TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS documents_fts_cleanup_batches (
  id INTEGER PRIMARY KEY CHECK (id = 1)
);

DROP TRIGGER IF EXISTS documents_fts_cleanup_queue_delete_fts;

CREATE TRIGGER IF NOT EXISTS documents_fts_cleanup_batches_delete_fts
AFTER INSERT ON documents_fts_cleanup_batches
BEGIN
  DELETE FROM documents_fts WHERE document_id IN (
    SELECT document_id FROM documents_fts_cleanup_queue
  );
  DELETE FROM documents_fts_cleanup_queue;
  DELETE FROM documents_fts_cleanup_batches;
END;

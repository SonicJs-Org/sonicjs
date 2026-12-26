-- Migration 0012: atomic fallback cleanup queue for old-worker FTS rows
--
-- A pre-mapping worker can leave an unmapped row in documents_fts for a document_id. New write
-- paths queue that document_id conditionally inside the same atomic batch as the document
-- mutation; the trigger below then removes any remaining document_id rows. Healthy writes insert
-- no queue row, so they never fall back to an unindexed documents_fts scan.

CREATE TABLE IF NOT EXISTS documents_fts_cleanup_queue (
  document_id TEXT PRIMARY KEY
);

CREATE TRIGGER IF NOT EXISTS documents_fts_cleanup_queue_delete_fts
AFTER INSERT ON documents_fts_cleanup_queue
BEGIN
  DELETE FROM documents_fts WHERE document_id = NEW.document_id;
  DELETE FROM documents_fts_cleanup_queue WHERE document_id = NEW.document_id;
END;

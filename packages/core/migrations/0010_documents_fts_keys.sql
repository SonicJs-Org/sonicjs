-- Migration 0010: indexed document_id -> documents_fts rowid keys
--
-- documents_fts is an FTS5 virtual table. Its `document_id` column is UNINDEXED, so the old
-- `DELETE FROM documents_fts WHERE document_id = ?` on every document write scanned the whole
-- index. FTS5 rows can instead be addressed in O(log n) by their integer rowid.
--
-- Existing FTS rowids are already unique, stable integers, so the mapping adopts them directly.
-- No copy or rebuild of documents_fts is needed: the invariant is simply
--   documents_fts.rowid = documents_fts_keys.fts_rowid
-- and the existing content/ranking stays byte-for-byte intact. Duplicate document_ids (possible
-- only from inconsistent old writes) retain the newest row (MAX(rowid)); null/empty document_ids
-- are unaddressable and are removed.
--
-- The key table is rebuilt from the current FTS rows before any deletion. `INSERT OR IGNORE`
-- alone would retain a stale key (for example a key pointing at an old rowid after a pre-mapping
-- worker rewrote the row), and the cleanup delete below would then remove the document's valid
-- newer FTS row.

CREATE TABLE IF NOT EXISTS documents_fts_keys (
  fts_rowid INTEGER PRIMARY KEY,
  document_id TEXT NOT NULL UNIQUE
);

DELETE FROM documents_fts_keys;

INSERT INTO documents_fts_keys (fts_rowid, document_id)
SELECT MAX(rowid), document_id
FROM documents_fts
WHERE document_id IS NOT NULL AND document_id <> ''
GROUP BY document_id;

DELETE FROM documents_fts
WHERE rowid NOT IN (SELECT fts_rowid FROM documents_fts_keys);

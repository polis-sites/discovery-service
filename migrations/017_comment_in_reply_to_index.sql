-- Migration 017: Partial expression index for comment in_reply_to lookups
--
-- Adds a partial expression index on ds_content_metadata that accelerates
-- aggregation queries of the form
--
--     SELECT metadata->>'in_reply_to', COUNT(*)
--     FROM ds_content_metadata
--     WHERE type = 'pub.polis.comment' AND status = 'active'
--       AND metadata->>'in_reply_to' = ANY($1)
--     GROUP BY metadata->>'in_reply_to';
--
-- Powers the new POST /v1/content/comments/counts endpoint, which the
-- webapp's stream view calls to populate the comment-count badge on
-- cross-tenant post entries.
--
-- The index is partial — it only covers rows with type='pub.polis.comment'
-- AND status='active' — and expressional, keying on the JSONB extraction
-- metadata->>'in_reply_to'. This keeps the index small relative to the
-- full ds_content_metadata table and ensures the planner can use it for
-- the = ANY() predicate.
--
-- Rolling back: DROP INDEX IF EXISTS idx_ds_content_metadata_in_reply_to_active;

CREATE INDEX IF NOT EXISTS idx_ds_content_metadata_in_reply_to_active
  ON ds_content_metadata ((metadata->>'in_reply_to'))
  WHERE type = 'pub.polis.comment' AND status = 'active';

-- Migration 018: Composite partial expression index for latest-comment lookups
--
-- Adds a composite partial expression index on ds_content_metadata that powers
-- the new POST /v1/content/comments/latest endpoint, whose core query is
--
--     SELECT DISTINCT ON (metadata->>'in_reply_to')
--       metadata->>'in_reply_to', url, actor, version, metadata->>'timestamp'
--     FROM ds_content_metadata
--     WHERE type = 'pub.polis.comment' AND status = 'active'
--       AND metadata->>'in_reply_to' = ANY($1)
--     ORDER BY metadata->>'in_reply_to',
--              (metadata->>'timestamp') DESC NULLS LAST,
--              created_at DESC;
--
-- The webapp's stream read-focus mode calls it to show exactly one comment
-- (the most recent, blessed or not) per post.
--
-- Migration 017's index (idx_ds_content_metadata_in_reply_to_active) keys only
-- on metadata->>'in_reply_to', so it locates the matching rows but does NOT
-- cover the ORDER BY — Postgres would sort each group. This composite index
-- adds the (timestamp DESC, created_at DESC) sort keys so DISTINCT ON is served
-- by an index scan with no sort.
--
-- It is partial (type='pub.polis.comment' AND status='active') and expressional,
-- matching 017's predicate. Its leading column is metadata->>'in_reply_to', so
-- it also supersets 017 and can serve the counts GROUP BY; 017 is kept for now
-- (cheap, safe) and may be dropped later.
--
-- Rolling back: DROP INDEX IF EXISTS idx_ds_content_metadata_latest_comment;

CREATE INDEX IF NOT EXISTS idx_ds_content_metadata_latest_comment
  ON ds_content_metadata
     ((metadata->>'in_reply_to'), (metadata->>'timestamp') DESC, created_at DESC)
  WHERE type = 'pub.polis.comment' AND status = 'active';

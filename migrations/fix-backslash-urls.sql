-- Fix Windows backslash URLs in DS database
-- Run manually against the Fly Postgres DB after deploying the DS code fix.
--
-- Background: Windows users' filepath.Join() produces backslashes in paths,
-- which leak into URLs stored in ds_content_metadata and ds_events.
--
-- Uses position() with dollar-quoted backslash to avoid escape ambiguity.

BEGIN;

-- 1. Fix ds_content_metadata.url
-- Handle unique constraint: skip rows where the corrected URL already exists
UPDATE ds_content_metadata
SET url = REPLACE(url, E'\\', '/')
WHERE position(E'\\' in url) > 0
  AND NOT EXISTS (
    SELECT 1 FROM ds_content_metadata AS dup
    WHERE dup.type = ds_content_metadata.type
      AND dup.url = REPLACE(ds_content_metadata.url, E'\\', '/')
  );

-- 2. Fix ds_events.payload URL fields
UPDATE ds_events
SET payload = jsonb_set(payload, '{url}', to_jsonb(REPLACE(payload->>'url', E'\\', '/')))
WHERE position(E'\\' in payload->>'url') > 0;

UPDATE ds_events
SET payload = jsonb_set(payload, '{in_reply_to}', to_jsonb(REPLACE(payload->>'in_reply_to', E'\\', '/')))
WHERE position(E'\\' in payload->>'in_reply_to') > 0;

UPDATE ds_events
SET payload = jsonb_set(payload, '{root_post}', to_jsonb(REPLACE(payload->>'root_post', E'\\', '/')))
WHERE position(E'\\' in payload->>'root_post') > 0;

UPDATE ds_events
SET payload = jsonb_set(payload, '{target}', to_jsonb(REPLACE(payload->>'target', E'\\', '/')))
WHERE position(E'\\' in payload->>'target') > 0;

UPDATE ds_events
SET payload = jsonb_set(payload, '{target_url}', to_jsonb(REPLACE(payload->>'target_url', E'\\', '/')))
WHERE position(E'\\' in payload->>'target_url') > 0;

UPDATE ds_events
SET payload = jsonb_set(payload, '{comment_url}', to_jsonb(REPLACE(payload->>'comment_url', E'\\', '/')))
WHERE position(E'\\' in payload->>'comment_url') > 0;

UPDATE ds_events
SET payload = jsonb_set(payload, '{source_url}', to_jsonb(REPLACE(payload->>'source_url', E'\\', '/')))
WHERE position(E'\\' in payload->>'source_url') > 0;

COMMIT;

-- Verification: should return 0 rows each
-- SELECT * FROM ds_content_metadata WHERE position(E'\\' in url) > 0;
-- SELECT * FROM ds_events WHERE position(E'\\' in payload->>'url') > 0
--    OR position(E'\\' in payload->>'in_reply_to') > 0
--    OR position(E'\\' in payload->>'root_post') > 0
--    OR position(E'\\' in payload->>'target') > 0
--    OR position(E'\\' in payload->>'target_url') > 0
--    OR position(E'\\' in payload->>'comment_url') > 0
--    OR position(E'\\' in payload->>'source_url') > 0;

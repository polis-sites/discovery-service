-- Migration 023: the signed time of the last act accepted for each content row
--
-- A registration's signature used to be good for ever: anyone holding one could send it again and bring back
-- content its author had unpublished or removed, or put an older version over a newer one. last_signed_at holds
-- the time inside the newest signed request accepted for the row (register, unregister or unpublish), and a
-- registration whose signed time is not later is refused.
--
-- NULL means no accepted request for this row has carried a time since this column arrived. It is never backfilled.
--
-- schema/postgres.sql carries the same statement and runs at every boot, so this file is the record of the
-- change, not a step to run.
--
-- Rolling back: redeploy the previous image, which ignores the column.

ALTER TABLE ds_content_metadata ADD COLUMN IF NOT EXISTS last_signed_at TIMESTAMPTZ;

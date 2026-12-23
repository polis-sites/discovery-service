-- Migration 024: the signed time of the last decision accepted for each blessing
--
-- A decision (grant or deny) was good for five minutes after it was signed, however often it was sent and whatever
-- its author decided since: a copy of a grant could undo the deny that followed it. last_signed_at holds the time
-- inside the newest decision accepted for the row, and one signed no later is refused.
--
-- NULL means no decision has been accepted since this column arrived. It is never backfilled.
--
-- schema/postgres.sql carries the same statement and runs at every boot, so this file is the record of the
-- change, not a step to run.
--
-- Rolling back: redeploy the previous image, which ignores the column.

ALTER TABLE ds_relationship_metadata ADD COLUMN IF NOT EXISTS last_signed_at TIMESTAMPTZ;

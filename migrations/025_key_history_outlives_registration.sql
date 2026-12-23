-- Migration 025: a site's key history outlives its registration
--
-- ds_key_history rows were deleted with the site's registration (ON DELETE CASCADE), and ds_content_metadata refers
-- to them, so the database refused to unregister any site that had registered content: the request answered 500 and
-- nothing was removed. The history now stays when a site leaves. That is also what lets its published posts and
-- comments still be checked: they are kept, and each needs the key that signed it.
--
-- Deleting an account (the operator's POST /v1/admin/sites/delete) deletes the key history itself, as before.
--
-- schema/postgres.sql carries the same statement and runs at every boot, so this file is the record of the
-- change, not a step to run.
--
-- Rolling back: redeploy the previous image. It never recreates the constraint, and unregistering keeps working. A
-- site that then registers again is refused with an error until the newer image is back (migration 026).

ALTER TABLE ds_key_history DROP CONSTRAINT IF EXISTS ds_key_history_domain_fkey;

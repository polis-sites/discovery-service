-- Migration 020: record who signed an event, on whose behalf, under what authority
--
-- An event used to carry one party, `actor`, and every
-- reader assumed that party signed it. Custody breaks the assumption: an
-- operator holding a tenant's key signs as the tenant. These columns record the
-- three facts separately, at ingestion:
--
--   signed_by  — the domain whose published key verified `signature`
--   principal  — on whose behalf (today always the same value as `actor`)
--   authority  — self | <custody grant URL> | none | withdrawn | unknown
--
-- ⛔ ACCEPT AND RECORD, NEVER REJECT. `none` is "no grant was found", never
-- "unauthorised"; `unknown` is "could not look" and is distinct from `none`.
--
-- ⛔ IMMUTABLE. A row records what was true at registration. A later withdrawal
-- is prospective and never rewrites it — there is no UPDATE path, on purpose.
--
-- ⚠️ BOTH TABLES, SAME ORDER. archive_events() moves rows with
-- `INSERT … SELECT *`, which is positional, so ds_events and ds_events_archive
-- must gain identical columns in identical order.
--
-- Nullable and NEVER BACKFILLED: a row written before this migration was not
-- recorded, and writing `self` into it now would be the DS asserting something
-- it did not observe. The API omits the three fields for such a row.
--
-- Rolling back:
--   ALTER TABLE ds_events DROP COLUMN IF EXISTS signed_by;
--   ALTER TABLE ds_events DROP COLUMN IF EXISTS principal;
--   ALTER TABLE ds_events DROP COLUMN IF EXISTS authority;
--   ALTER TABLE ds_events_archive DROP COLUMN IF EXISTS signed_by;
--   ALTER TABLE ds_events_archive DROP COLUMN IF EXISTS principal;
--   ALTER TABLE ds_events_archive DROP COLUMN IF EXISTS authority;

ALTER TABLE ds_events ADD COLUMN IF NOT EXISTS signed_by TEXT;
ALTER TABLE ds_events ADD COLUMN IF NOT EXISTS principal TEXT;
ALTER TABLE ds_events ADD COLUMN IF NOT EXISTS authority TEXT;
ALTER TABLE ds_events_archive ADD COLUMN IF NOT EXISTS signed_by TEXT;
ALTER TABLE ds_events_archive ADD COLUMN IF NOT EXISTS principal TEXT;
ALTER TABLE ds_events_archive ADD COLUMN IF NOT EXISTS authority TEXT;

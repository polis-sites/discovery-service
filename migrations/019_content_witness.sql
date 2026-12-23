-- Migration 019: persist the DS's witness countersignature on content rows
--
-- POST /v1/content now countersigns what it verified and
-- returns the witness record to the client, which publishes it. Until now
-- ds_content_metadata had no column for it, so "a site's witness can be rebuilt
-- from the DS" was a claim with nothing behind it. These columns mirror
-- ds_registered_sites.service_attestation / attestation_key_id.
--
-- ⛔ THE RULE: these columns describe the row's CURRENT version, or they are
-- NULL. No third state, no history, no conditional preservation.
--
-- The DS is a CACHE of witness testimony; the site's published witness file is
-- the RECORD (Law 1). (type, url) is UNIQUE and rows are UPSERTED, so a
-- re-registration overwrites these columns — including with NULL when the DS
-- runs without a witness key. That is the cache going cold, not data loss. A
-- NULL here means "the DS cannot tell you", NEVER "no witness ever existed",
-- and a superseded version's witness survives only in the site's published
-- copy, which is why that set is merged and never replaced.
--
-- ⚠️ RETAINED, NOT READABLE: nothing reads these columns back yet (no endpoint
-- returns them, and mapContentRow does not map them). Read-back is a named
-- follow-up, not a capability.
--
-- attested_at is TEXT, not TIMESTAMPTZ: it must stay the byte-identical
-- witnessed_at string that went into the signature, and a timestamp column
-- would re-render it on the way out.
--
-- Nullable, and never backfilled: a row registered before this migration was
-- not witnessed, and a backdated countersignature is the exact lie the witness
-- exists to prevent.
--
-- Rolling back:
--   ALTER TABLE ds_content_metadata DROP COLUMN IF EXISTS service_attestation;
--   ALTER TABLE ds_content_metadata DROP COLUMN IF EXISTS attestation_key_id;
--   ALTER TABLE ds_content_metadata DROP COLUMN IF EXISTS attested_at;

ALTER TABLE ds_content_metadata ADD COLUMN IF NOT EXISTS service_attestation TEXT;
ALTER TABLE ds_content_metadata ADD COLUMN IF NOT EXISTS attestation_key_id TEXT;
ALTER TABLE ds_content_metadata ADD COLUMN IF NOT EXISTS attested_at TEXT;

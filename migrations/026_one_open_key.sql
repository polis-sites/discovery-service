-- Migration 026: a domain has one open key
--
-- ds_key_history marks a site's current key by an empty valid_until. Nothing kept that to one row: a rotation sent
-- twice at the same moment succeeded twice and left two, and after the next rotation the older key was still taken as
-- current, though its owner had retired it. A rotation now closes the old key only while it is open, and this index
-- refuses a second open row.
--
-- The UPDATE first closes any extra open row already there: the newest stays, and each earlier one ends when the
-- newest began.
--
-- schema/postgres.sql carries the same statements and runs at every boot, so this file is the record of the change,
-- not a step to run.
--
-- Rolling back: redeploy the previous image. A site that unregistered and registers again while it runs is refused
-- with an error (that image adds a second open row, which this index stops), until the newer image is back.

UPDATE ds_key_history k SET valid_until = GREATEST(k.valid_from, newest.valid_from)
FROM (
  SELECT DISTINCT ON (domain) domain, id, valid_from FROM ds_key_history
  WHERE valid_until IS NULL ORDER BY domain, id DESC
) newest
WHERE k.domain = newest.domain AND k.valid_until IS NULL AND k.id <> newest.id;
CREATE UNIQUE INDEX IF NOT EXISTS uq_ds_key_history_one_open ON ds_key_history(domain) WHERE valid_until IS NULL;

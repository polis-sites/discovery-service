-- Migration 021: the discovery service publishes a history of its own signing keys
--
-- Before this, a DS served any key it had held by id (admin_ds_keys) but no list
-- of them and no signed handover from one to the next, so a retired DS key was
-- trusted on the DS's word over TLS alone. This table is the record the DS
-- publishes as public_key_history in its .well-known/polis, modelled on a site's.
--
-- Genesis is written by the DS at its first boot after this ships, for the key it
-- is running. Keys retired before that have no handover (their private keys are
-- gone) and stay fetchable by id only. Nothing is backfilled.
--
-- schema/postgres.sql carries the same CREATE TABLE IF NOT EXISTS and runs at
-- every boot, so this file is the record of the change, not a step to run.
--
-- Rolling back: DROP TABLE IF EXISTS admin_ds_key_history;
--   (⚠️ this destroys handover signatures nothing can reproduce)

-- admin_ds_key_history: the DS's own key history, published in its
-- .well-known/polis as public_key_history (current + history, oldest-first).
-- Each row after genesis carries the PREDECESSOR key's handover signature
-- (SSHSIG namespace pub.polis.ds.key-handover). A staged row is a handover the
-- running DS signed for a key not yet installed; a boot on that key publishes it.
-- ⛔ Append-only: a published row is never updated or deleted, because its
-- handover was made by a private key the DS no longer holds. valid_from is TEXT
-- on purpose: it is the byte-identical string inside the signed message.
CREATE TABLE IF NOT EXISTS admin_ds_key_history (
  epoch           INTEGER PRIMARY KEY CHECK (epoch >= 0),
  key_id          TEXT NOT NULL UNIQUE,
  public_key      TEXT NOT NULL,
  valid_from      TEXT NOT NULL,
  transition_sig  TEXT,
  staged          BOOLEAN NOT NULL DEFAULT false,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK ((epoch = 0) = (transition_sig IS NULL))
);

-- Migration 027: the write pause
--
-- One row means the operator has paused public writes (server/src/write-pause.ts); no row means they are open. The
-- table holds the state, not the process, so a pause covers every machine and outlives a restart.
--
-- schema/postgres.sql carries the same statement and runs at every boot, so this file is the record of the change,
-- not a step to run.
--
-- Rolling back: redeploy the previous image, which ignores the table. ⚠️ A pause in force stops being applied.

CREATE TABLE IF NOT EXISTS ds_write_pause (
  only_row   BOOLEAN PRIMARY KEY DEFAULT true CHECK (only_row),
  reason     TEXT NOT NULL,
  paused_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

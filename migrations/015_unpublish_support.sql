-- Migration 015: Support unpublish status for content and orphaned status for blessings
--
-- Unpublish is a clean-break retraction: content status='unpublished', version history
-- deleted locally, and any future republish is treated as a fresh publication.
--
-- New content status: 'unpublished' (author-retracted, distinct from 'removed')
-- New blessing status: 'orphaned' (blessed comment whose parent post was unpublished)
--
-- No DDL changes needed (status columns are TEXT). Adding partial indexes for query performance.

CREATE INDEX IF NOT EXISTS idx_ds_content_metadata_unpublished
  ON ds_content_metadata(type, actor) WHERE status = 'unpublished';

CREATE INDEX IF NOT EXISTS idx_ds_rel_metadata_orphaned
  ON ds_relationship_metadata(type, status) WHERE status = 'orphaned';

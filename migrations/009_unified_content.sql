-- Migration 009: Unified Content Metadata + Table Namespacing
-- Version: 0.8.0
--
-- This migration:
-- 1. Drops old content-specific tables (posts_metadata, comment_metadata, polis_versions)
-- 2. Renames existing tables to ds_/admin_ prefixed names
-- 3. Creates unified ds_content_metadata and ds_relationship_metadata tables
-- 4. Recreates functions with new table references

-- ============================================================================
-- STEP 1: Drop old content-specific tables and related objects
-- ============================================================================

-- Drop triggers on old tables first
DROP TRIGGER IF EXISTS tr_comment_metadata_bf_update ON comment_metadata;
DROP TRIGGER IF EXISTS tr_posts_metadata_bf_update ON posts_metadata;

-- Drop old content-specific tables
DROP TABLE IF EXISTS posts_metadata CASCADE;
DROP TABLE IF EXISTS comment_metadata CASCADE;

-- Drop old enum type
DROP TYPE IF EXISTS blessing_status_enum CASCADE;

-- Drop polis_versions and its function
DROP TABLE IF EXISTS polis_versions CASCADE;
DROP FUNCTION IF EXISTS set_latest_version(TEXT, TEXT) CASCADE;

-- ============================================================================
-- STEP 2: Rename existing tables to namespaced names
-- ============================================================================

ALTER TABLE registered_sites RENAME TO ds_registered_sites;
ALTER TABLE events RENAME TO ds_events;
ALTER TABLE domain_migrations RENAME TO ds_domain_migrations;
ALTER TABLE blocked_domains RENAME TO admin_blocked_domains;
ALTER TABLE blocked_types RENAME TO admin_blocked_types;
ALTER TABLE stream_config RENAME TO admin_stream_config;
ALTER TABLE rate_limits RENAME TO admin_rate_limits;

-- Rename indexes to match new table names
ALTER INDEX IF EXISTS idx_events_type RENAME TO idx_ds_events_type;
ALTER INDEX IF EXISTS idx_events_actor RENAME TO idx_ds_events_actor;
ALTER INDEX IF EXISTS idx_events_type_actor RENAME TO idx_ds_events_type_actor;
ALTER INDEX IF EXISTS idx_registered_sites_domain RENAME TO idx_ds_registered_sites_domain;
ALTER INDEX IF EXISTS idx_domain_migrations_old_domain RENAME TO idx_ds_domain_migrations_old_domain;
ALTER INDEX IF EXISTS idx_domain_migrations_new_domain RENAME TO idx_ds_domain_migrations_new_domain;
ALTER INDEX IF EXISTS idx_rate_limits_window RENAME TO idx_admin_rate_limits_window;

-- Rename triggers on renamed tables
ALTER TRIGGER tr_registered_sites_default_registry ON ds_registered_sites
  RENAME TO tr_ds_registered_sites_default_registry;
ALTER TRIGGER tr_registered_sites_bf_update ON ds_registered_sites
  RENAME TO tr_ds_registered_sites_bf_update;

-- ============================================================================
-- STEP 3: Recreate functions with new table references
-- ============================================================================

-- Recreate increment_rate_limit to reference admin_rate_limits
CREATE OR REPLACE FUNCTION public.increment_rate_limit(
  p_domain TEXT,
  p_endpoint TEXT,
  p_limit INTEGER,
  p_window_seconds INTEGER
)
RETURNS JSON AS $$
DECLARE
  v_window_start TIMESTAMPTZ;
  v_current_count INTEGER;
  v_window_end TIMESTAMPTZ;
  v_retry_after INTEGER;
BEGIN
  v_window_start := date_trunc('second', NOW())
    - (EXTRACT(EPOCH FROM NOW())::INTEGER % p_window_seconds) * INTERVAL '1 second';
  v_window_end := v_window_start + (p_window_seconds * INTERVAL '1 second');

  INSERT INTO public.admin_rate_limits (domain, endpoint, window_start, request_count)
  VALUES (p_domain, p_endpoint, v_window_start, 1)
  ON CONFLICT (domain, endpoint, window_start)
  DO UPDATE SET request_count = admin_rate_limits.request_count + 1
  RETURNING request_count INTO v_current_count;

  IF v_current_count > p_limit THEN
    v_retry_after := EXTRACT(EPOCH FROM (v_window_end - NOW()))::INTEGER;
    RETURN json_build_object(
      'allowed', false,
      'current_count', v_current_count,
      'limit', p_limit,
      'retry_after_seconds', v_retry_after
    );
  END IF;

  RETURN json_build_object(
    'allowed', true,
    'current_count', v_current_count,
    'limit', p_limit
  );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = '';

-- Recreate cleanup_rate_limits to reference admin_rate_limits
CREATE OR REPLACE FUNCTION public.cleanup_rate_limits()
RETURNS INTEGER AS $$
DECLARE
  v_count INTEGER;
BEGIN
  DELETE FROM public.admin_rate_limits
  WHERE window_start < NOW() - INTERVAL '24 hours';

  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = '';

-- Recreate migrate_domain to reference ds_content_metadata
CREATE OR REPLACE FUNCTION public.migrate_domain(
  p_old_domain TEXT,
  p_new_domain TEXT
)
RETURNS JSON AS $$
DECLARE
  v_count INTEGER;
BEGIN
  -- Update content URLs and actor for matching rows
  UPDATE public.ds_content_metadata
  SET
    url = REPLACE(url,
      'https://' || p_old_domain || '/',
      'https://' || p_new_domain || '/'),
    actor = p_new_domain
  WHERE actor = p_old_domain;

  GET DIAGNOSTICS v_count = ROW_COUNT;

  RETURN json_build_object('count', v_count);
END;
$$ language plpgsql security definer set search_path = '';

-- ============================================================================
-- STEP 4: Create unified content metadata table
-- ============================================================================

CREATE TABLE public.ds_content_metadata (
  id                 BIGSERIAL PRIMARY KEY,
  type               TEXT NOT NULL,
  url                TEXT NOT NULL,
  version            TEXT NOT NULL,
  actor              TEXT NOT NULL,
  author             TEXT NOT NULL,
  signature          TEXT NOT NULL,
  signature_verified BOOLEAN DEFAULT false,
  public_key         TEXT,
  metadata           JSONB NOT NULL DEFAULT '{}',
  created_at         TIMESTAMPTZ DEFAULT now(),
  updated_at         TIMESTAMPTZ DEFAULT now(),
  UNIQUE (type, url)
);

CREATE INDEX idx_ds_content_metadata_type ON public.ds_content_metadata(type);
CREATE INDEX idx_ds_content_metadata_actor ON public.ds_content_metadata(actor);
CREATE INDEX idx_ds_content_metadata_url ON public.ds_content_metadata(url);
CREATE INDEX idx_ds_content_metadata_gin ON public.ds_content_metadata USING GIN (metadata);

-- RLS policies
ALTER TABLE public.ds_content_metadata ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Public read" ON public.ds_content_metadata
  FOR SELECT USING (true);

CREATE POLICY "Service write" ON public.ds_content_metadata
  FOR ALL USING (auth.role() = 'service_role');

-- Trigger for updated_at
CREATE TRIGGER tr_ds_content_metadata_bf_update
  BEFORE UPDATE ON ds_content_metadata
  FOR EACH ROW
  EXECUTE FUNCTION public.fn_row_updated();

-- ============================================================================
-- STEP 5: Create relationships metadata table
-- ============================================================================

CREATE TABLE public.ds_relationship_metadata (
  id         BIGSERIAL PRIMARY KEY,
  type       TEXT NOT NULL,
  source_url TEXT NOT NULL,
  target_url TEXT NOT NULL,
  actor      TEXT NOT NULL,
  status     TEXT,
  signature  TEXT,
  metadata   JSONB NOT NULL DEFAULT '{}',
  created_at TIMESTAMPTZ DEFAULT now(),
  updated_at TIMESTAMPTZ DEFAULT now(),
  UNIQUE (type, source_url, target_url)
);

CREATE INDEX idx_ds_rel_metadata_type ON public.ds_relationship_metadata(type);
CREATE INDEX idx_ds_rel_metadata_source ON public.ds_relationship_metadata(source_url);
CREATE INDEX idx_ds_rel_metadata_target ON public.ds_relationship_metadata(target_url);
CREATE INDEX idx_ds_rel_metadata_actor ON public.ds_relationship_metadata(actor);
CREATE INDEX idx_ds_rel_metadata_status ON public.ds_relationship_metadata(status);
CREATE INDEX idx_ds_rel_metadata_gin ON public.ds_relationship_metadata USING GIN (metadata);

-- RLS policies
ALTER TABLE public.ds_relationship_metadata ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Public read" ON public.ds_relationship_metadata
  FOR SELECT USING (true);

CREATE POLICY "Service write" ON public.ds_relationship_metadata
  FOR ALL USING (auth.role() = 'service_role');

-- Trigger for updated_at
CREATE TRIGGER tr_ds_rel_metadata_bf_update
  BEFORE UPDATE ON ds_relationship_metadata
  FOR EACH ROW
  EXECUTE FUNCTION public.fn_row_updated();

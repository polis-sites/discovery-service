-- Migration: Add notifications infrastructure
-- Date: 2026-01-21
--
-- Adds tables for Phase 1 of the notifications feature:
-- 1. rate_limits - Per-domain rate limiting
-- 2. polis_versions - CLI version tracking

-- ============================================================================
-- RATE LIMITS TABLE
-- ============================================================================

-- rate_limits table tracks per-domain rate limits for API endpoints
-- Cleanup via pg_cron (hourly) - see cleanup function below
CREATE TABLE public.rate_limits (
  -- Composite primary key: one row per domain+endpoint+window
  domain TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  window_start TIMESTAMPTZ NOT NULL,
  request_count INTEGER NOT NULL DEFAULT 1,

  PRIMARY KEY (domain, endpoint, window_start)
);

-- Index for cleanup queries
CREATE INDEX idx_rate_limits_window ON public.rate_limits(window_start);

-- RLS policies
ALTER TABLE public.rate_limits ENABLE ROW LEVEL SECURITY;

-- Policy: Service role can read (for rate limit checks)
CREATE POLICY "Allow service role read rate_limits" ON public.rate_limits
  FOR SELECT
  USING (true);

-- Policy: Service role can insert (for new rate limit entries)
CREATE POLICY "Allow service role insert rate_limits" ON public.rate_limits
  FOR INSERT
  WITH CHECK (true);

-- Policy: Service role can update (for incrementing counts)
CREATE POLICY "Allow service role update rate_limits" ON public.rate_limits
  FOR UPDATE
  USING (true);

-- Policy: Service role can delete (for cleanup)
CREATE POLICY "Allow service role delete rate_limits" ON public.rate_limits
  FOR DELETE
  USING (true);

-- ============================================================================
-- INCREMENT RATE LIMIT FUNCTION
-- ============================================================================

-- Function to atomically increment rate limit counter
-- Returns: { allowed: boolean, current_count: number, limit: number, retry_after_seconds?: number }
--
-- Usage:
--   SELECT * FROM increment_rate_limit('example.com', 'notifications', 60, 60);
--   -- Returns: { "allowed": true, "current_count": 1, "limit": 60 }
--
-- Parameters:
--   p_domain: The domain making the request
--   p_endpoint: Endpoint identifier (e.g., 'notifications', 'follow-announce', 'polis-version')
--   p_limit: Maximum requests allowed in the window
--   p_window_seconds: Window duration in seconds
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
  -- Calculate current window start (truncate to window boundary)
  v_window_start := date_trunc('second', NOW())
    - (EXTRACT(EPOCH FROM NOW())::INTEGER % p_window_seconds) * INTERVAL '1 second';
  v_window_end := v_window_start + (p_window_seconds * INTERVAL '1 second');

  -- Try to insert or update atomically
  INSERT INTO public.rate_limits (domain, endpoint, window_start, request_count)
  VALUES (p_domain, p_endpoint, v_window_start, 1)
  ON CONFLICT (domain, endpoint, window_start)
  DO UPDATE SET request_count = rate_limits.request_count + 1
  RETURNING request_count INTO v_current_count;

  -- Check if over limit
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

-- Grant execute permission to service role
GRANT EXECUTE ON FUNCTION public.increment_rate_limit(TEXT, TEXT, INTEGER, INTEGER) TO service_role;

-- ============================================================================
-- RATE LIMIT CLEANUP FUNCTION
-- ============================================================================

-- Function to clean up old rate limit entries
-- Should be called by pg_cron hourly
-- Removes entries older than 24 hours
CREATE OR REPLACE FUNCTION public.cleanup_rate_limits()
RETURNS INTEGER AS $$
DECLARE
  v_count INTEGER;
BEGIN
  DELETE FROM public.rate_limits
  WHERE window_start < NOW() - INTERVAL '24 hours';

  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = '';

-- Grant execute permission to service role
GRANT EXECUTE ON FUNCTION public.cleanup_rate_limits() TO service_role;

-- ============================================================================
-- POLIS VERSIONS TABLE
-- ============================================================================

-- polis_versions table tracks CLI version releases
-- Used for upgrade notifications
CREATE TABLE public.polis_versions (
  -- Primary key
  id BIGSERIAL PRIMARY KEY,

  -- Version information
  version TEXT NOT NULL UNIQUE,           -- Semantic version (e.g., "0.36.0")
  released_at TIMESTAMPTZ NOT NULL,       -- When this version was released
  release_notes TEXT,                     -- Markdown release notes
  download_url TEXT NOT NULL,             -- URL to download the release
  checksum_sha256 TEXT,                   -- SHA-256 checksum of the release

  -- Flags
  is_latest BOOLEAN NOT NULL DEFAULT FALSE,  -- Only one row should have is_latest=true
  is_prerelease BOOLEAN NOT NULL DEFAULT FALSE,  -- Pre-release versions

  -- Timestamps
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Index for latest version lookup
CREATE INDEX idx_polis_versions_latest ON public.polis_versions(is_latest) WHERE is_latest = TRUE;

-- Index for version comparison
CREATE INDEX idx_polis_versions_version ON public.polis_versions(version);

-- RLS policies
ALTER TABLE public.polis_versions ENABLE ROW LEVEL SECURITY;

-- Policy: Anyone can read versions (no auth required)
CREATE POLICY "Allow read all polis_versions" ON public.polis_versions
  FOR SELECT
  USING (true);

-- Policy: Service role can insert (for release management)
CREATE POLICY "Allow service role insert polis_versions" ON public.polis_versions
  FOR INSERT
  WITH CHECK (true);

-- Policy: Service role can update (for updating is_latest flag)
CREATE POLICY "Allow service role update polis_versions" ON public.polis_versions
  FOR UPDATE
  USING (true);

-- ============================================================================
-- SET LATEST VERSION FUNCTION
-- ============================================================================

-- Function to set a version as the latest
-- Ensures only one version has is_latest=true
CREATE OR REPLACE FUNCTION public.set_latest_version(p_version TEXT)
RETURNS JSON AS $$
DECLARE
  v_found BOOLEAN;
BEGIN
  -- Check version exists
  SELECT EXISTS(SELECT 1 FROM public.polis_versions WHERE version = p_version) INTO v_found;

  IF NOT v_found THEN
    RETURN json_build_object('success', false, 'error', 'Version not found');
  END IF;

  -- Clear existing latest flag
  UPDATE public.polis_versions SET is_latest = FALSE WHERE is_latest = TRUE;

  -- Set new latest
  UPDATE public.polis_versions SET is_latest = TRUE WHERE version = p_version;

  RETURN json_build_object('success', true, 'version', p_version);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = '';

-- Grant execute permission to service role
GRANT EXECUTE ON FUNCTION public.set_latest_version(TEXT) TO service_role;

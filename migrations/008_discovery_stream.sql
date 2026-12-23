-- Migration: Discovery Stream Infrastructure
-- Date: 2026-02-09
--
-- Creates the events table for the discovery stream (ordered event log)
-- and operator control tables for moderation.

-- ============================================================================
-- EVENTS TABLE
-- ============================================================================

CREATE TABLE public.events (
  id         BIGSERIAL PRIMARY KEY,
  type       TEXT NOT NULL,
  timestamp  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  actor      TEXT NOT NULL,
  signature  TEXT NOT NULL,
  payload    JSONB NOT NULL,
  CONSTRAINT events_type_not_empty CHECK (type != ''),
  CONSTRAINT events_actor_not_empty CHECK (actor != '')
);

CREATE INDEX idx_events_type ON public.events (type);
CREATE INDEX idx_events_actor ON public.events (actor);
CREATE INDEX idx_events_type_actor ON public.events (type, actor);

-- RLS: service role can INSERT/SELECT, public can SELECT
ALTER TABLE public.events ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Allow read all events" ON public.events
  FOR SELECT
  USING (true);

CREATE POLICY "Allow service role insert events" ON public.events
  FOR INSERT
  WITH CHECK (true);

-- Service role needs DELETE for purge operations
CREATE POLICY "Allow service role delete events" ON public.events
  FOR DELETE
  USING (true);

-- ============================================================================
-- OPERATOR CONTROL TABLES
-- ============================================================================

-- Blocked domains: prevent specific domains from publishing events
CREATE TABLE public.blocked_domains (
  domain      TEXT PRIMARY KEY,
  scope       TEXT NOT NULL DEFAULT 'stream',  -- 'stream' or 'full'
  reason      TEXT,
  blocked_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE public.blocked_domains ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Allow service role all blocked_domains" ON public.blocked_domains
  FOR ALL
  USING (true);

-- Blocked event types: prevent specific event types
CREATE TABLE public.blocked_types (
  type        TEXT PRIMARY KEY,
  reason      TEXT,
  blocked_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE public.blocked_types ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Allow service role all blocked_types" ON public.blocked_types
  FOR ALL
  USING (true);

-- Stream configuration (mode, allowed types, etc.)
CREATE TABLE public.stream_config (
  key         TEXT PRIMARY KEY,
  value       JSONB NOT NULL
);

ALTER TABLE public.stream_config ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Allow service role all stream_config" ON public.stream_config
  FOR ALL
  USING (true);

-- Seed default mode: blocklist (allow everything except blocked)
INSERT INTO public.stream_config (key, value)
VALUES ('mode', '{"mode": "blocklist", "allowed_types": []}');

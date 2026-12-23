-- Migration 011: Quip queue for discover.polis.pub automated posts
--
-- DEPRECATED: The ds_discover_queue table and Supabase edge function have been
-- retired. Quip publishing now runs via cron + polis CLI on the Fly.io machine.
-- This migration is kept for history only. The table can be dropped:
--   DROP TABLE IF EXISTS ds_discover_queue CASCADE;
--
-- Original description:
-- Creates the ds_discover_queue table to hold pre-written quips that are
-- published hourly by the ds-discover-publish edge function.

-- ============================================================================
-- ds_discover_queue — Auto-Publish Content Queue
-- ============================================================================

CREATE TABLE public.ds_discover_queue (
  id           BIGSERIAL PRIMARY KEY,
  body         TEXT NOT NULL,                        -- 1-2 sentence post body (markdown)
  title        TEXT,                                 -- optional short title (auto-generated if null)
  status       TEXT NOT NULL DEFAULT 'pending',      -- pending | published | skipped
  category     TEXT,                                 -- optional: code, philosophy, stats, humor
  published_at TIMESTAMPTZ,                          -- set when published
  post_path    TEXT,                                 -- set when published (e.g., posts/20260210/signing-go.md)
  created_at   TIMESTAMPTZ DEFAULT NOW()
);

-- Index for efficient random selection of pending quips
CREATE INDEX idx_discover_queue_status ON public.ds_discover_queue(status)
  WHERE status = 'pending';

-- RLS: service role only (internal use)
ALTER TABLE public.ds_discover_queue ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Service role full access" ON public.ds_discover_queue
  FOR ALL USING (auth.role() = 'service_role');

-- ============================================================================
-- pg_cron: Hourly trigger for ds-discover-publish
-- ============================================================================
-- Requires pg_cron and pg_net extensions (enabled in Supabase dashboard).
--
-- IMPORTANT: Replace the two placeholder values below before running:
--   <SUPABASE_URL>    — your Supabase project URL (e.g. https://xxx.supabase.co)
--   <OPERATOR_API_KEY> — the same key set via `supabase secrets set OPERATOR_API_KEY=...`

CREATE EXTENSION IF NOT EXISTS pg_cron;
CREATE EXTENSION IF NOT EXISTS pg_net;

SELECT cron.schedule(
  'discover-publish-hourly',
  '0 * * * *',  -- top of every hour
  $$
  SELECT net.http_post(
    url := '<SUPABASE_URL>/functions/v1/ds-discover-publish',
    headers := jsonb_build_object(
      'Content-Type', 'application/json',
      'Authorization', 'Bearer <OPERATOR_API_KEY>'
    ),
    body := '{}'::jsonb
  );
  $$
);

-- Migration 016: Sites listing with derived last-active timestamp
--
-- Adds a view that joins ds_registered_sites with the max(created_at)
-- across ds_events per actor. Powers the new GET /v1/sites/list
-- endpoint (06-profiles Phase 3) with sort=activity. Also exposes a
-- post_count column (filtered to type='pub.polis.post.published') so
-- polis's web app can show "N posts" inline in the profile entry without a
-- second round-trip.
--
-- View-only — no schema change to the underlying tables, no backfill,
-- no triggers. Pure read-side join. Existing readers/writers continue
-- to work unchanged. Rolling back is `DROP VIEW IF EXISTS
-- ds_sites_with_activity;`.
--
-- Performance: the per-row subqueries scan ds_events with the
-- existing idx_ds_events_actor index, so cost is O(distinct actors).
-- If the profiles directory grows to thousands of sites and listSites
-- shows latency, replace the view with a materialized view refreshed
-- every minute (still backwards-compatible — same column set).

CREATE OR REPLACE VIEW ds_sites_with_activity AS
  SELECT
    s.id,
    s.domain,
    s.registry_url,
    s.author_name,
    s.description,
    s.created_at,
    s.updated_at,
    -- last_active_at: max event timestamp across ds_events (any
    -- activity counts — post, comment, follow, blessing — not just
    -- new posts).
    (
      SELECT MAX(created_at)
      FROM ds_events
      WHERE actor = s.domain
    ) AS last_active_at,
    -- post_count: count of active post content rows by this actor.
    -- Sourced from ds_content_metadata (the source of truth for
    -- content) rather than ds_events (which would over-count via
    -- republish events).
    (
      SELECT COUNT(*)
      FROM ds_content_metadata
      WHERE actor = s.domain
        AND type = 'pub.polis.post'
        AND status = 'active'
    )::BIGINT AS post_count,
    -- recent_post: the actor's most-recent active post URL + the
    -- title/published_at extracted from the JSONB metadata. NULL
    -- when the actor has no active posts.
    rp.recent_post_url,
    rp.recent_post_title,
    rp.recent_post_published_at
  FROM ds_registered_sites s
  LEFT JOIN LATERAL (
    SELECT
      url AS recent_post_url,
      metadata->>'title' AS recent_post_title,
      metadata->>'published_at' AS recent_post_published_at
    FROM ds_content_metadata
    WHERE actor = s.domain
      AND type = 'pub.polis.post'
      AND status = 'active'
    ORDER BY (metadata->>'published_at') DESC NULLS LAST, updated_at DESC
    LIMIT 1
  ) rp ON TRUE;

COMMENT ON VIEW ds_sites_with_activity IS
  'Read-only join of ds_registered_sites with derived last_active_at, post_count, and the actor''s most-recent active post (recent_post_*). Powers GET /v1/sites/list (06-profiles Phase 3). The email column is deliberately omitted from the view so site-list responses cannot leak it.';

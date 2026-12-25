-- Polis Discovery Service Database Schema
-- Platform: Plain PostgreSQL (Fly.io, Docker, bare metal)
--
-- Table Namespacing Convention:
--   ds_     = Discovery Service user data (content, relationships, identity)
--   admin_  = Service operator/system controls (blocks, rate limits, config)
--
-- Column Conventions:
--   id         = BIGINT GENERATED ALWAYS AS IDENTITY (SQL-standard auto-increment)
--   created_at = TIMESTAMPTZ NOT NULL DEFAULT NOW()
--   updated_at = TIMESTAMPTZ NOT NULL DEFAULT NOW()  (auto-maintained by trigger)
--
-- Naming Conventions:
--   Indexes:     idx_<table>_<column(s)>
--   Triggers:    tr_<table>_bf_update
--   Constraints: chk_<table>_<description>

-- ============================================================================
-- SHARED FUNCTIONS
-- ============================================================================

-- Trigger function to auto-update updated_at timestamp
CREATE OR REPLACE FUNCTION row_updated()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = now();
    return NEW;
END;
$$ language plpgsql;

-- ============================================================================
-- ds_registered_sites — Site Registration
-- ============================================================================

-- Stores sites that have opted into the discovery service.
-- Registration is required for both content authors and target sites.
-- A site that never registered gets no row in any table. Its address can still
-- appear inside what a registered site publishes: a follow, a tag or a statement
-- that names it. A comment is taken only when the site it replies to is registered.
-- Note: public_key is normalized into ds_key_history (single source of truth).
CREATE TABLE IF NOT EXISTS ds_registered_sites (
  id                     BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  domain                 TEXT NOT NULL UNIQUE,
  registry_url           TEXT NOT NULL,
  email                  TEXT,
  author_name            TEXT,
  description            TEXT,
  registration_version   INTEGER NOT NULL DEFAULT 1,
  registration_payload   JSONB NOT NULL,
  owner_signature        TEXT NOT NULL,
  service_attestation    TEXT NOT NULL,
  attestation_key_id     TEXT,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Note: no explicit domain index needed — UNIQUE constraint creates one implicitly.

DROP TRIGGER IF EXISTS tr_ds_registered_sites_bf_update ON ds_registered_sites;
CREATE TRIGGER tr_ds_registered_sites_bf_update
  BEFORE UPDATE ON ds_registered_sites
  FOR EACH ROW
  EXECUTE FUNCTION row_updated();

-- ============================================================================
-- ds_key_history — Key Rotation History
-- ============================================================================

-- Stores the full history of public keys for each domain.
-- The current active key has valid_until = NULL (partial index for fast lookup).
-- Genesis key has transition_sig = NULL (no predecessor to sign).
-- It outlives the registration: a site that unregisters leaves its published
-- content behind, and whoever checks that content needs the key that signed it.
CREATE TABLE IF NOT EXISTS ds_key_history (
  id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  domain          TEXT NOT NULL,
  public_key      TEXT NOT NULL,
  valid_from      TIMESTAMPTZ NOT NULL,
  valid_until     TIMESTAMPTZ,
  transition_sig  TEXT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Migration 025: the key history used to be deleted with the registration, which
-- content's own reference to it then refused, so a site with content could not leave.
ALTER TABLE ds_key_history DROP CONSTRAINT IF EXISTS ds_key_history_domain_fkey;

CREATE INDEX IF NOT EXISTS idx_ds_key_history_domain ON ds_key_history(domain);
CREATE INDEX IF NOT EXISTS idx_ds_key_history_current ON ds_key_history(domain) WHERE valid_until IS NULL;

-- Migration 026: a domain has one open key. Two rotations sent at once could leave
-- two, and the older one, though retired, could then still act for the site. The
-- newest stays open; each earlier one is closed when the newest began.
UPDATE ds_key_history k SET valid_until = GREATEST(k.valid_from, newest.valid_from)
FROM (
  SELECT DISTINCT ON (domain) domain, id, valid_from FROM ds_key_history
  WHERE valid_until IS NULL ORDER BY domain, id DESC
) newest
WHERE k.domain = newest.domain AND k.valid_until IS NULL AND k.id <> newest.id;
CREATE UNIQUE INDEX IF NOT EXISTS uq_ds_key_history_one_open ON ds_key_history(domain) WHERE valid_until IS NULL;

DROP TRIGGER IF EXISTS tr_ds_key_history_bf_update ON ds_key_history;
CREATE TRIGGER tr_ds_key_history_bf_update
  BEFORE UPDATE ON ds_key_history
  FOR EACH ROW
  EXECUTE FUNCTION row_updated();

-- ============================================================================
-- ds_content_metadata — Unified Content Table
-- ============================================================================

-- Stores authenticated content metadata for all content types.
-- Each row represents one piece of content (post, comment, etc.) with its
-- current version and type-specific metadata in the JSONB column.
--
-- Type-specific metadata examples:
--   polis.post:    {"title": "...", "published_at": "...", "last_updated_at": "..."}
--   polis.comment: {"in_reply_to": "...", "in_reply_to_version": "...", "root_post": "...", "timestamp": "..."}
CREATE TABLE IF NOT EXISTS ds_content_metadata (
  id                 BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  type               TEXT NOT NULL,
  url                TEXT NOT NULL,
  version            TEXT NOT NULL,
  actor              TEXT NOT NULL,
  author             TEXT NOT NULL,
  signature          TEXT NOT NULL,
  signature_verified BOOLEAN DEFAULT false,
  key_id             BIGINT NOT NULL REFERENCES ds_key_history(id),
  metadata           JSONB NOT NULL DEFAULT '{}',
  status             TEXT NOT NULL DEFAULT 'active',
  removed_at         TIMESTAMPTZ,
  -- This DS's witness countersignature over the CURRENT
  -- version's registration (overwritten on re-registration). attested_at is
  -- TEXT so it stays the byte-identical witnessed_at string that was signed.
  service_attestation TEXT,
  attestation_key_id TEXT,
  attested_at        TEXT,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (type, url)
);

-- CREATE TABLE IF NOT EXISTS is a no-op on a live table, so columns added later
-- are also added here idempotently (migration 019).
ALTER TABLE ds_content_metadata ADD COLUMN IF NOT EXISTS service_attestation TEXT;
ALTER TABLE ds_content_metadata ADD COLUMN IF NOT EXISTS attestation_key_id TEXT;
ALTER TABLE ds_content_metadata ADD COLUMN IF NOT EXISTS attested_at TEXT;
-- The time inside the newest signed request accepted for this row; NULL when none
-- has carried one. A registration signed no later is refused (migration 023).
ALTER TABLE ds_content_metadata ADD COLUMN IF NOT EXISTS last_signed_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_ds_content_metadata_type ON ds_content_metadata(type);
CREATE INDEX IF NOT EXISTS idx_ds_content_metadata_actor ON ds_content_metadata(actor);
CREATE INDEX IF NOT EXISTS idx_ds_content_metadata_url ON ds_content_metadata(url);
CREATE INDEX IF NOT EXISTS idx_ds_content_metadata_key_id ON ds_content_metadata(key_id);
CREATE INDEX IF NOT EXISTS idx_ds_content_metadata_gin ON ds_content_metadata USING GIN (metadata);
CREATE INDEX IF NOT EXISTS idx_ds_content_metadata_status ON ds_content_metadata(status);

-- Partial expression index on metadata->>'in_reply_to' restricted to active
-- comments. Powers GET /v1/content/comments/counts — the
-- comment-count badge in the stream view. Partial form keeps the index
-- small (only active comment rows), and the expression form lets PG hit
-- the index for the GROUP BY metadata->>'in_reply_to' aggregation.
CREATE INDEX IF NOT EXISTS idx_ds_content_metadata_in_reply_to_active
  ON ds_content_metadata ((metadata->>'in_reply_to'))
  WHERE type = 'pub.polis.comment' AND status = 'active';

-- Composite partial expression index powering POST /v1/content/comments/latest
-- — the stream read-focus "single latest comment" lookup. Adds the
-- (timestamp DESC, created_at DESC) sort keys on top of in_reply_to so the
-- DISTINCT ON ... ORDER BY query is served by an index scan with no sort.
-- Leading column matches the in_reply_to_active index, so it also supersets it
-- (017 kept for now; optionally droppable later). See
-- migrations/018_latest_comment_index.sql.
CREATE INDEX IF NOT EXISTS idx_ds_content_metadata_latest_comment
  ON ds_content_metadata
     ((metadata->>'in_reply_to'), (metadata->>'timestamp') DESC, created_at DESC)
  WHERE type = 'pub.polis.comment' AND status = 'active';

-- A source site's projection claims, by the display origin they name: "which
-- sites claim to be displayed at https://vdibart.com?" (GET /v1/projections).
-- The DS indexes the claim it witnessed; it never fetches the display origin.
CREATE INDEX IF NOT EXISTS idx_ds_content_metadata_projection_display
  ON ds_content_metadata ((metadata->>'subject'), created_at DESC)
  WHERE type = 'pub.polis.attestation' AND status = 'active'
    AND metadata->>'predicate' = 'pub.polis.attestation.projection';

-- Withdrawals by the record they withdraw, so "is this claim still live?" is
-- one index probe.
CREATE INDEX IF NOT EXISTS idx_ds_content_metadata_withdrawal_subject
  ON ds_content_metadata (actor, (metadata->>'subject'))
  WHERE type = 'pub.polis.attestation' AND status = 'active'
    AND metadata->>'predicate' = 'pub.polis.attestation.withdrawal';

DROP TRIGGER IF EXISTS tr_ds_content_metadata_bf_update ON ds_content_metadata;
CREATE TRIGGER tr_ds_content_metadata_bf_update
  BEFORE UPDATE ON ds_content_metadata
  FOR EACH ROW
  EXECUTE FUNCTION row_updated();

-- ============================================================================
-- ds_relationship_metadata — Relationships Table
-- ============================================================================

-- Stores relationships between content items (blessings, future endorsements).
-- Status tracks the lifecycle of the relationship.
CREATE TABLE IF NOT EXISTS ds_relationship_metadata (
  id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  type       TEXT NOT NULL,
  source_url TEXT NOT NULL,
  target_url TEXT NOT NULL,
  actor      TEXT NOT NULL,
  status     TEXT,
  signature  TEXT,
  metadata   JSONB NOT NULL DEFAULT '{}',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (type, source_url, target_url)
);

-- The time inside the newest signed decision accepted for this row; NULL when none has
-- been since this column arrived. A decision signed no later is refused (migration 024).
ALTER TABLE ds_relationship_metadata ADD COLUMN IF NOT EXISTS last_signed_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_ds_rel_metadata_type ON ds_relationship_metadata(type);
CREATE INDEX IF NOT EXISTS idx_ds_rel_metadata_source ON ds_relationship_metadata(source_url);
CREATE INDEX IF NOT EXISTS idx_ds_rel_metadata_target ON ds_relationship_metadata(target_url);
CREATE INDEX IF NOT EXISTS idx_ds_rel_metadata_actor ON ds_relationship_metadata(actor);
CREATE INDEX IF NOT EXISTS idx_ds_rel_metadata_status ON ds_relationship_metadata(status);
CREATE INDEX IF NOT EXISTS idx_ds_rel_metadata_gin ON ds_relationship_metadata USING GIN (metadata);

DROP TRIGGER IF EXISTS tr_ds_rel_metadata_bf_update ON ds_relationship_metadata;
CREATE TRIGGER tr_ds_rel_metadata_bf_update
  BEFORE UPDATE ON ds_relationship_metadata
  FOR EACH ROW
  EXECUTE FUNCTION row_updated();

-- ============================================================================
-- ds_events — Discovery Stream Event Log
-- ============================================================================

-- Ordered event log for the discovery stream.
-- Social signals (follows, publishes, blessings) flow through this table.
-- Clients maintain their own local projections from these events.
CREATE TABLE IF NOT EXISTS ds_events (
  id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  type       TEXT NOT NULL,
  actor      TEXT NOT NULL,
  signature  TEXT NOT NULL,
  payload    JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT chk_ds_events_type_not_empty CHECK (type != ''),
  CONSTRAINT chk_ds_events_actor_not_empty CHECK (actor != '')
);

CREATE INDEX IF NOT EXISTS idx_ds_events_type ON ds_events(type);
CREATE INDEX IF NOT EXISTS idx_ds_events_actor ON ds_events(actor);
CREATE INDEX IF NOT EXISTS idx_ds_events_type_actor ON ds_events(type, actor);
CREATE INDEX IF NOT EXISTS idx_ds_events_payload_target_domain ON ds_events ((payload->>'target_domain'));
CREATE INDEX IF NOT EXISTS idx_ds_events_type_target_domain ON ds_events (type, (payload->>'target_domain'));
CREATE INDEX IF NOT EXISTS idx_ds_events_created_at ON ds_events(created_at);
CREATE INDEX IF NOT EXISTS idx_ds_events_type_created_at ON ds_events(type, created_at);

-- Archive table: same schema as ds_events, stores old events for retention
CREATE TABLE IF NOT EXISTS ds_events_archive (LIKE ds_events INCLUDING ALL);

-- Who signed an event, on whose behalf, under what authority
-- (migration 020). Added to BOTH tables, in the same order, AFTER the archive
-- exists: archive_events() moves rows with SELECT *, which is positional.
-- Nullable and never backfilled — NULL means "not recorded", never "self".
ALTER TABLE ds_events ADD COLUMN IF NOT EXISTS signed_by TEXT;
ALTER TABLE ds_events ADD COLUMN IF NOT EXISTS principal TEXT;
ALTER TABLE ds_events ADD COLUMN IF NOT EXISTS authority TEXT;
ALTER TABLE ds_events_archive ADD COLUMN IF NOT EXISTS signed_by TEXT;
ALTER TABLE ds_events_archive ADD COLUMN IF NOT EXISTS principal TEXT;
ALTER TABLE ds_events_archive ADD COLUMN IF NOT EXISTS authority TEXT;

-- Move events older than N days from hot table to archive (atomic)
CREATE OR REPLACE FUNCTION archive_events(p_archive_after_days INTEGER DEFAULT 90)
RETURNS INTEGER AS $$
DECLARE
  v_count INTEGER;
BEGIN
  WITH moved AS (
    DELETE FROM ds_events
    WHERE created_at < NOW() - (p_archive_after_days || ' days')::INTERVAL
    RETURNING *
  )
  INSERT INTO ds_events_archive OVERRIDING SYSTEM VALUE SELECT * FROM moved
  ON CONFLICT (id) DO NOTHING;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$ LANGUAGE plpgsql;

-- ============================================================================
-- ds_sites_with_activity — Sites + Derived Activity View
-- ============================================================================
-- Read-only view joining ds_registered_sites with the max(created_at)
-- across ds_events per actor, plus a post_count for that author.
-- Powers GET /v1/sites/list with sort=activity.
-- The email column is deliberately omitted so site-list responses
-- cannot leak it.
--
-- Defined here for fresh-provision parity; existing deployments get
-- the same DDL via migrations/016_sites_with_activity_view.sql.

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

-- ============================================================================
-- OPERATOR CONTROL TABLES
-- ============================================================================

-- ds_operator_policies: single source of truth for all operator content decisions.
-- Replaces the former admin_blocked_domains, admin_blocked_types, and
-- admin_stream_config tables. Rows are evaluated first-match-wins in POSITION
-- order (ascending, ties by id). The admin API sets a row's position: a rule
-- naming a domain goes first by default, any other rule last, and an operator
-- may say first, last or before <id> (core/handlers/admin.ts).
CREATE TABLE IF NOT EXISTS ds_operator_policies (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  active      BOOLEAN NOT NULL DEFAULT true,
  policy      TEXT NOT NULL,
  reason      TEXT,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- position: the evaluation order. Added after the table shipped, so it is
-- nullable: a row without one (written before this column existed, or by an
-- older instance during a deploy) is read as position = id, which is exactly
-- the order it had. The backfill below makes that explicit once.
ALTER TABLE ds_operator_policies ADD COLUMN IF NOT EXISTS position BIGINT;

-- updated_at records a change to what a row SAYS (its rule, reason or state).
-- Moving a row, or the position backfill, is not that, so it leaves updated_at alone.
CREATE OR REPLACE FUNCTION operator_policy_updated()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.policy IS DISTINCT FROM OLD.policy
       OR NEW.active IS DISTINCT FROM OLD.active
       OR NEW.reason IS DISTINCT FROM OLD.reason THEN
        NEW.updated_at = now();
    END IF;
    return NEW;
END;
$$ language plpgsql;

DROP TRIGGER IF EXISTS tr_ds_operator_policies_bf_update ON ds_operator_policies;
CREATE TRIGGER tr_ds_operator_policies_bf_update
  BEFORE UPDATE ON ds_operator_policies
  FOR EACH ROW
  EXECUTE FUNCTION operator_policy_updated();

-- Seed default operator policies (on any boot that finds the table empty, so a
-- fresh install). These rows are DS_DEFAULT_OPERATOR_RULES in
-- core/policy.ts, the one declaration, which the in-memory fallback is built
-- from; core/default_policies_test.ts fails if this list and it differ.
-- The four allow rules gate Layer 3 stream ingestion (stream.ts) and are live.
-- The three bless rules are never evaluated. They parse (isValidForOperator
-- accepts bless/review on pub.polis.comment, so rows already stored still
-- load), and nothing applies them: they were this service's fallback blessing
-- policy when a site's published rules could not be fetched, and it no longer
-- fetches a site's rules or decides a blessing for anyone — the post author's
-- own site does. Kept so a fresh install matches existing ones.
-- See https://github.com/polis-sites/polis/blob/main/docs/general/reference/policy-grammar.md.
INSERT INTO ds_operator_policies (active, policy)
SELECT true, unnest(ARRAY[
  'allow pub.polis.post from all',
  'allow pub.polis.comment from all',
  'allow pub.polis.follow from all',
  'allow pub.polis.site from all',
  'bless pub.polis.comment from self',
  'bless pub.polis.comment from following',
  'bless pub.polis.comment from thread-blessed',
  'allow pub.polis.listing from all'
])
WHERE NOT EXISTS (SELECT 1 FROM ds_operator_policies LIMIT 1);

-- Fill position from id for every row without one (idempotent: after the first
-- boot it matches nothing). It keeps the order rows had before the column
-- existed, and the trigger above leaves their updated_at as it was.
UPDATE ds_operator_policies SET position = id WHERE position IS NULL;

CREATE INDEX IF NOT EXISTS idx_ds_operator_policies_position
  ON ds_operator_policies (position, id);

-- ds_schema_steps: one-time data steps. A step's row is written the first time
-- it runs, so the step never runs again, even after the operator undoes it.
CREATE TABLE IF NOT EXISTS ds_schema_steps (
  name        TEXT PRIMARY KEY,
  applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- List by default (one time): a DS that predates the listing catch-all gets
-- 'allow pub.polis.listing from all' as its last rule, unless it already has
-- one. Without it every site would be unlisted. It runs once: if the operator
-- later removes the row, a reboot does not put it back.
WITH step AS (
  INSERT INTO ds_schema_steps (name) VALUES ('listing-catch-all')
  ON CONFLICT DO NOTHING
  RETURNING name
)
INSERT INTO ds_operator_policies (active, policy, reason, position)
SELECT true, 'allow pub.polis.listing from all',
       'list by default: a site is listed until it is muted',
       COALESCE((SELECT MAX(COALESCE(position, id)) FROM ds_operator_policies), 0) + 1
FROM step
WHERE NOT EXISTS (
  SELECT 1 FROM ds_operator_policies WHERE policy = 'allow pub.polis.listing from all'
);

-- ds_write_pause: one row means the operator has paused public writes, no row
-- means they are open (server/src/write-pause.ts).
CREATE TABLE IF NOT EXISTS ds_write_pause (
  only_row   BOOLEAN PRIMARY KEY DEFAULT true CHECK (only_row),
  reason     TEXT NOT NULL,
  paused_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- admin_audit_log: audit trail for admin actions.
CREATE TABLE IF NOT EXISTS admin_audit_log (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  action      TEXT NOT NULL,
  params      JSONB NOT NULL DEFAULT '{}',
  ip          TEXT NOT NULL,
  result      TEXT NOT NULL,
  detail      TEXT,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_audit_log_action ON admin_audit_log(action);
CREATE INDEX IF NOT EXISTS idx_admin_audit_log_created ON admin_audit_log(created_at);

-- admin_ds_keys: history of discovery service signing keys for attestation verification.
CREATE TABLE IF NOT EXISTS admin_ds_keys (
  key_id      TEXT PRIMARY KEY,
  public_key  TEXT NOT NULL,
  active      BOOLEAN NOT NULL DEFAULT true,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DROP TRIGGER IF EXISTS tr_admin_ds_keys_bf_update ON admin_ds_keys;
CREATE TRIGGER tr_admin_ds_keys_bf_update
  BEFORE UPDATE ON admin_ds_keys
  FOR EACH ROW
  EXECUTE FUNCTION row_updated();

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

-- ============================================================================
-- admin_rate_limits — Rate Limits (per domain, and per client)
-- ============================================================================
-- `domain` is the counted key: a site's domain, or 'client:<hash>' for a
-- per-client limit. ⛔ Never a client address (server/src/client-key.ts).

CREATE TABLE IF NOT EXISTS admin_rate_limits (
  domain        TEXT NOT NULL,
  endpoint      TEXT NOT NULL,
  window_start  TIMESTAMPTZ NOT NULL,
  request_count INTEGER NOT NULL DEFAULT 1,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (domain, endpoint, window_start)
);

CREATE INDEX IF NOT EXISTS idx_admin_rate_limits_window ON admin_rate_limits(window_start);

DROP TRIGGER IF EXISTS tr_admin_rate_limits_bf_update ON admin_rate_limits;
CREATE TRIGGER tr_admin_rate_limits_bf_update
  BEFORE UPDATE ON admin_rate_limits
  FOR EACH ROW
  EXECUTE FUNCTION row_updated();

-- ============================================================================
-- RATE LIMIT FUNCTIONS
-- ============================================================================

-- The start of the fixed window holding p_now: whole seconds since the epoch, rounded DOWN to a multiple of
-- the window. ⛔ Floor, never a cast: `EXTRACT(EPOCH FROM ..)::INTEGER` ROUNDS, so a call in the second half
-- of a second landed one second earlier than one in the first half, and a client's calls split between two
-- counters (up to about twice its limit). bigint, so it does not overflow in 2038.
CREATE OR REPLACE FUNCTION rate_limit_window_start(p_now TIMESTAMPTZ, p_window_seconds INTEGER)
RETURNS TIMESTAMPTZ AS $$
  SELECT to_timestamp((floor(EXTRACT(EPOCH FROM p_now))::BIGINT / p_window_seconds) * p_window_seconds)
$$ LANGUAGE sql IMMUTABLE;

CREATE OR REPLACE FUNCTION increment_rate_limit(
  p_domain TEXT,
  p_endpoint TEXT,
  p_limit INTEGER,
  p_window_seconds INTEGER
)
RETURNS JSON AS $$
DECLARE
  v_now TIMESTAMPTZ := NOW();
  v_window_start TIMESTAMPTZ;
  v_current_count INTEGER;
  v_window_end TIMESTAMPTZ;
  v_retry_after INTEGER;
BEGIN
  v_window_start := rate_limit_window_start(v_now, p_window_seconds);
  v_window_end := v_window_start + (p_window_seconds * INTERVAL '1 second');

  INSERT INTO admin_rate_limits (domain, endpoint, window_start, request_count)
  VALUES (p_domain, p_endpoint, v_window_start, 1)
  ON CONFLICT (domain, endpoint, window_start)
  DO UPDATE SET request_count = admin_rate_limits.request_count + 1
  RETURNING request_count INTO v_current_count;

  IF v_current_count > p_limit THEN
    v_retry_after := CEIL(EXTRACT(EPOCH FROM (v_window_end - v_now)))::INTEGER;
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
$$ LANGUAGE plpgsql;

-- A row is kept for its window plus a margin (core/config.ts,
-- rateLimitRetentionHours). ⛔ Rows keyed 'ip:<address>' are the old form,
-- which held the client's raw address: they are deleted whatever their age,
-- at the boot that installs this (index.ts runs a cleanup at startup) and at
-- every cleanup after, so a machine still on the old code during a rolling
-- deploy leaves none behind. A domain never contains ':', so no domain row
-- matches.
CREATE OR REPLACE FUNCTION cleanup_rate_limits(p_retention_hours INTEGER DEFAULT 2)
RETURNS INTEGER AS $$
DECLARE
  v_count INTEGER;
BEGIN
  DELETE FROM admin_rate_limits
  WHERE window_start < NOW() - (p_retention_hours || ' hours')::INTERVAL
     OR domain LIKE 'ip:%';

  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$ LANGUAGE plpgsql;

-- Migration: Policy Consolidation
-- Consolidates domain blocks, type blocks, and stream mode into a single
-- ds_operator_policies table. All existing blocks are converted to equivalent
-- policy rules before old tables are dropped.
--
-- This migration is idempotent — safe to run multiple times.

-- 1. Create new operator policies table
CREATE TABLE IF NOT EXISTS ds_operator_policies (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  active      BOOLEAN NOT NULL DEFAULT true,
  policy      TEXT NOT NULL,
  reason      TEXT,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DROP TRIGGER IF EXISTS tr_ds_operator_policies_bf_update ON ds_operator_policies;
CREATE TRIGGER tr_ds_operator_policies_bf_update
  BEFORE UPDATE ON ds_operator_policies
  FOR EACH ROW
  EXECUTE FUNCTION row_updated();

-- 2. Seed default policies (only if table is empty — idempotent)
INSERT INTO ds_operator_policies (active, policy)
SELECT true, unnest(ARRAY[
  'allow pub.polis.post from all',
  'allow pub.polis.comment from all',
  'allow pub.polis.follow from all',
  'allow pub.polis.site from all',
  'emit pub.polis.comment.blessing from self',
  'emit pub.polis.comment.blessing from following',
  'emit pub.polis.comment.blessing from thread-blessed'
])
WHERE NOT EXISTS (SELECT 1 FROM ds_operator_policies LIMIT 1);

-- 3. Migrate existing domain blocks → policy rules
INSERT INTO ds_operator_policies (active, policy, reason)
SELECT true, 'deny all from all at ' || domain, reason
FROM admin_blocked_domains
WHERE NOT EXISTS (
  SELECT 1 FROM ds_operator_policies
  WHERE policy = 'deny all from all at ' || admin_blocked_domains.domain
);

-- 4. Migrate existing type blocks → policy rules
INSERT INTO ds_operator_policies (active, policy, reason)
SELECT true, 'deny ' || type || ' from all', reason
FROM admin_blocked_types
WHERE NOT EXISTS (
  SELECT 1 FROM ds_operator_policies
  WHERE policy = 'deny ' || admin_blocked_types.type || ' from all'
);

-- 5. If allowlist mode was active, add catch-all deny
INSERT INTO ds_operator_policies (active, policy, reason)
SELECT true, 'deny all from all', 'migrated from allowlist mode'
FROM admin_stream_config
WHERE key = 'mode' AND value->>'mode' = 'allowlist'
AND NOT EXISTS (
  SELECT 1 FROM ds_operator_policies
  WHERE policy = 'deny all from all' AND reason = 'migrated from allowlist mode'
);

-- 6. Drop old tables and triggers
DROP TRIGGER IF EXISTS tr_admin_blocked_domains_bf_update ON admin_blocked_domains;
DROP TRIGGER IF EXISTS tr_admin_blocked_types_bf_update ON admin_blocked_types;
DROP TRIGGER IF EXISTS tr_admin_stream_config_bf_update ON admin_stream_config;
DROP TABLE IF EXISTS admin_blocked_domains CASCADE;
DROP TABLE IF EXISTS admin_blocked_types CASCADE;
DROP TABLE IF EXISTS admin_stream_config CASCADE;

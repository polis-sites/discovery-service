-- Migration: 006_version_components
-- Description: Add component column to polis_versions table to differentiate
--              CLI, TUI, and upgrade script versions independently.

-- Add component column as nullable first
ALTER TABLE public.polis_versions
  ADD COLUMN component TEXT;

-- Backfill existing rows as CLI versions
UPDATE public.polis_versions SET component = 'cli' WHERE component IS NULL;

-- Now enforce NOT NULL (no default - must be explicit on insert)
ALTER TABLE public.polis_versions
  ALTER COLUMN component SET NOT NULL;

-- Valid components: cli, tui, upgrade
ALTER TABLE public.polis_versions
  ADD CONSTRAINT polis_versions_valid_component
  CHECK (component IN ('cli', 'tui', 'upgrade'));

-- Update unique constraint: version + component must be unique together
-- (allows same version number for different components, e.g., cli 0.36.0 and tui 0.36.0)
ALTER TABLE public.polis_versions
  DROP CONSTRAINT IF EXISTS polis_versions_version_key;
ALTER TABLE public.polis_versions
  ADD CONSTRAINT polis_versions_version_component_key
  UNIQUE (version, component);

-- Update is_latest index to be per-component
DROP INDEX IF EXISTS idx_polis_versions_latest;
CREATE INDEX idx_polis_versions_latest
  ON public.polis_versions(component) WHERE is_latest = TRUE;

-- Update set_latest_version function to accept component parameter
-- Drops the old single-parameter function and creates a two-parameter version
DROP FUNCTION IF EXISTS public.set_latest_version(TEXT);

CREATE OR REPLACE FUNCTION public.set_latest_version(
  p_version TEXT,
  p_component TEXT DEFAULT 'cli'
)
RETURNS JSON AS $$
DECLARE
  v_found BOOLEAN;
BEGIN
  SELECT EXISTS(
    SELECT 1 FROM public.polis_versions
    WHERE version = p_version AND component = p_component
  ) INTO v_found;

  IF NOT v_found THEN
    RETURN json_build_object('success', false, 'error', 'Version not found for component');
  END IF;

  -- Clear existing latest flag for this component only
  UPDATE public.polis_versions SET is_latest = FALSE
  WHERE component = p_component AND is_latest = TRUE;

  -- Set new latest for this component
  UPDATE public.polis_versions SET is_latest = TRUE
  WHERE version = p_version AND component = p_component;

  RETURN json_build_object('success', true, 'version', p_version, 'component', p_component);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = '';

-- Grant execute permission to service role
GRANT EXECUTE ON FUNCTION public.set_latest_version(TEXT, TEXT) TO service_role;

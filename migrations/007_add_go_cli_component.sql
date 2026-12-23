-- Migration: 007_add_go_cli_component
-- Description: Add go-cli as valid component type for Go CLI binary distribution

-- Drop and recreate the constraint to add go-cli as a valid component
ALTER TABLE public.polis_versions
  DROP CONSTRAINT IF EXISTS polis_versions_valid_component;

ALTER TABLE public.polis_versions
  ADD CONSTRAINT polis_versions_valid_component
  CHECK (component IN ('cli', 'tui', 'upgrade', 'go-cli'));

-- Migration: Allow full migration history
-- Removes unique constraint to allow A->B->A round trips and re-migrations
-- This enables full history tracking for auditing and analysis

DROP INDEX IF EXISTS idx_domain_migrations_unique;

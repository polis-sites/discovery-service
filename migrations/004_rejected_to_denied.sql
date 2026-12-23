-- Migration: Rename 'rejected' to 'denied' in blessing_status_enum
-- Date: 2026-01-08
--
-- This aligns the database enum with CLI terminology where we use
-- "deny" as the verb (polis blessing deny) rather than "reject".

ALTER TYPE public.blessing_status_enum RENAME VALUE 'rejected' TO 'denied';

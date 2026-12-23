-- Migration 013: Add random display_order to ds_discover_queue
--
-- DEPRECATED: See migration 011 for details. The ds_discover_queue table is
-- no longer used. This migration is kept for history only.
--
-- Original description:
-- Pre-assigns a random sort order so the publish function always picks
-- the next quip deterministically (lowest display_order where status = pending)
-- while the overall sequence appears random.

-- Add the column (nullable initially so existing rows aren't blocked)
ALTER TABLE public.ds_discover_queue
  ADD COLUMN display_order INTEGER;

-- Assign shuffled sequential integers to ALL rows (random permutation)
-- so the order is preserved even after resetting status back to 'pending'
WITH shuffled AS (
  SELECT id, row_number() OVER (ORDER BY random()) AS rn
    FROM public.ds_discover_queue
)
UPDATE public.ds_discover_queue q
   SET display_order = s.rn
  FROM shuffled s
 WHERE q.id = s.id;

-- Make it non-nullable with a default for future inserts
-- New quips get a random integer in 1..1000000, slotting in among existing values
ALTER TABLE public.ds_discover_queue
  ALTER COLUMN display_order SET NOT NULL,
  ALTER COLUMN display_order SET DEFAULT floor(random() * 1000000 + 1)::integer;

-- Replace the old status-only index with one that covers ordering
DROP INDEX IF EXISTS idx_discover_queue_status;
CREATE INDEX idx_discover_queue_pending_order
    ON public.ds_discover_queue(display_order)
 WHERE status = 'pending';

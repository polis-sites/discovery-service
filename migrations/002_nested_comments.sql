-- Migration: 002_nested_comments.sql
-- Description: Add support for nested comment threads and thread-specific auto-blessing
--
-- BREAKING CHANGE: in_reply_to semantics changed
-- - Before: in_reply_to always pointed to the original post
-- - After: in_reply_to points to the immediate parent (post OR comment)
-- - New field root_post always points to the original post
--
-- For existing data, root_post = in_reply_to (since all existing comments are direct replies)

-- Step 1: Add root_post column (allow NULL initially for backfill)
ALTER TABLE public.comment_metadata
  ADD COLUMN root_post TEXT;

-- Step 2: Add constraint (before backfill, constraint allows NULL)
ALTER TABLE public.comment_metadata
  ADD CONSTRAINT root_post_format
  CHECK (root_post IS NULL OR root_post ~ '^https://');

-- Step 3: Backfill existing records
-- For all existing records, root_post = in_reply_to (they were direct post replies)
UPDATE public.comment_metadata
SET root_post = in_reply_to
WHERE root_post IS NULL;

-- Step 4: Make root_post NOT NULL (after backfill)
ALTER TABLE public.comment_metadata
  ALTER COLUMN root_post SET NOT NULL;

-- Step 5: Update constraint to disallow NULL
ALTER TABLE public.comment_metadata
  DROP CONSTRAINT root_post_format;
ALTER TABLE public.comment_metadata
  ADD CONSTRAINT root_post_format
  CHECK (root_post ~ '^https://');

-- Step 6: Create index for thread-specific auto-blessing queries
-- Query: "Has this author been blessed anywhere on this post's thread?"
CREATE INDEX idx_comment_metadata_thread_blessing
  ON public.comment_metadata(root_post, author_domain, blessing_status);

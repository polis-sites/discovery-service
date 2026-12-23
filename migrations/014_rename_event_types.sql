-- Migration 014: Rename polis.* event types to pub.polis.* namespace
-- Blessing events move under comment content type hierarchy:
--   polis.blessing.* → pub.polis.comment.blessing.*
-- All other polis.* events get pub. prefix:
--   polis.post.* → pub.polis.post.*
--   polis.comment.* → pub.polis.comment.*
--   polis.follow.* → pub.polis.follow.*
--   polis.site.* → pub.polis.site.*

-- Order matters: rename blessings first (special case), then bulk rename the rest.

-- 1. Rename blessing events (polis.blessing.* → pub.polis.comment.blessing.*)
UPDATE events SET type = REPLACE(type, 'polis.blessing.', 'pub.polis.comment.blessing.') WHERE type LIKE 'polis.blessing.%';

-- 2. Bulk rename remaining polis.* events to pub.polis.*
UPDATE events SET type = REPLACE(type, 'polis.', 'pub.polis.') WHERE type LIKE 'polis.%' AND type NOT LIKE 'pub.polis.%';

-- 3. Rename content types
UPDATE content SET type = REPLACE(type, 'polis.', 'pub.polis.') WHERE type LIKE 'polis.%' AND type NOT LIKE 'pub.polis.%';

-- 4. Rename relationship types (polis.blessing → pub.polis.comment.blessing)
UPDATE relationships SET type = 'pub.polis.comment.blessing' WHERE type = 'polis.blessing';

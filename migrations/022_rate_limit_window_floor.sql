-- Migration 022: a rate-limit window's start is rounded down, never to the nearest second
--
-- increment_rate_limit computed its window start as
--   date_trunc('second', NOW()) - (EXTRACT(EPOCH FROM NOW())::INTEGER % p_window_seconds) seconds
-- The cast ROUNDS, while date_trunc truncates, so a call in the second half of a second (and, at the end of a
-- window, every such call) landed one second earlier than a call in the first half. A client's calls in one
-- hour were split between two counters, so a client or site could make up to about twice its limit before
-- being refused, and a refusal's retry_after was a second out. Found as a test that failed whenever its calls
-- straddled a half second (server/src/client-key_test.ts).
--
-- The start is now rate_limit_window_start(now, window), which floors the epoch seconds (as BIGINT, which also
-- removes a 2038 overflow), and retry_after is rounded up.
--
-- schema/postgres.sql carries the same CREATE OR REPLACE FUNCTION and runs at every boot, so this file is the
-- record of the change, not a step to run. At the deploy that ships it, a counter already split this hour
-- simply stops growing; the next window is counted in one row.
--
-- Rolling back: redeploy the previous image; its boot replaces the function with the old body.

CREATE OR REPLACE FUNCTION rate_limit_window_start(p_now TIMESTAMPTZ, p_window_seconds INTEGER)
RETURNS TIMESTAMPTZ AS $$
  SELECT to_timestamp((floor(EXTRACT(EPOCH FROM p_now))::BIGINT / p_window_seconds) * p_window_seconds)
$$ LANGUAGE sql IMMUTABLE;

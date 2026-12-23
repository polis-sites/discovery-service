/**
 * A rate-limit window is a fixed window: every call inside it counts in ONE row, whatever part of a second it
 * arrives in. The start used to be computed with `EXTRACT(EPOCH FROM NOW())::INTEGER`, which ROUNDS, so a call
 * in the second half of a second counted one second earlier than one in the first half: a client's calls split
 * between two counters, and it could make up to about twice its limit. The full suite caught it as a test that
 * failed whenever its calls straddled a half second.
 *
 *   deno test --allow-read --allow-net --allow-env --allow-write server/src/rate-limit-window_test.ts
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import { openTestDatabase } from './testing/pglite.ts';

async function windowStart(db: Awaited<ReturnType<typeof openTestDatabase>>, now: string, seconds: number) {
  const rows = await db.query<{ s: string }>(
    `SELECT to_char(rate_limit_window_start('${now}'::timestamptz, ${seconds}) AT TIME ZONE 'UTC',
                    'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS s`,
  );
  return rows[0].s;
}

Deno.test('rate limit window - every moment of an hour falls in the window that starts on the hour', async () => {
  const db = await openTestDatabase();
  try {
    for (const now of [
      '2026-12-22T04:00:00.000Z',
      '2026-12-22T04:05:00.400Z',
      '2026-12-22T04:05:00.500Z', // the half second the old cast rounded up
      '2026-12-22T04:05:00.600Z',
      '2026-12-22T04:05:00.999Z',
      '2026-12-22T04:59:59.600Z', // rounded up into the next hour before
    ]) {
      assertEquals(await windowStart(db, now, 3600), '2026-12-22T04:00:00Z', now);
    }
    assertEquals(await windowStart(db, '2026-12-22T05:00:00.000Z', 3600), '2026-12-22T05:00:00Z');
  } finally {
    await db.close();
  }
});

Deno.test('rate limit window - a window that is not an hour starts on a multiple of its length', async () => {
  const db = await openTestDatabase();
  try {
    assertEquals(await windowStart(db, '2026-12-22T04:05:59.700Z', 60), '2026-12-22T04:05:00Z');
    assertEquals(await windowStart(db, '2026-12-22T04:05:59.700Z', 86400), '2026-12-22T00:00:00Z');
    // Past 2038, where a 32-bit count of seconds would have overflowed.
    assertEquals(await windowStart(db, '2040-01-01T00:30:00.600Z', 3600), '2040-01-01T00:00:00Z');
  } finally {
    await db.close();
  }
});

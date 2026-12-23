/**
 * The DS counts in-flight timed() storage operations so pool saturation, its
 * first bottleneck, is measured. The counter must always come back down,
 * including when an operation throws, and each poolStats() call reports the
 * peak of its own interval.
 */

import { assertEquals, assertRejects } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { openTestDatabase } from './testing/pglite.ts';

// timed() is private; the tests reach it through an index so they can hold an
// operation open and make one throw.
type Timed = <T>(label: string, fn: () => Promise<T>) => Promise<T>;

Deno.test('poolStats - counts in-flight timed operations and their peak', async () => {
  const db = await openTestDatabase();
  try {
    const storage = db.storage;
    const timed = (storage as unknown as { timed: Timed }).timed.bind(storage);
    storage.poolStats(); // start a clean interval

    let release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    const a = timed('a', () => held);
    const b = timed('b', () => held);
    assertEquals(storage.poolStats().in_flight, 2);
    release();
    await Promise.all([a, b]);

    // The interval that began with two in flight peaked at two…
    const after = storage.poolStats();
    assertEquals(after.in_flight, 0);
    assertEquals(after.peak_in_flight, 2);
    assertEquals(typeof after.pool_max, 'number');
    // …and the next one, with nothing in flight, starts from zero.
    assertEquals(storage.poolStats().peak_in_flight, 0, 'the peak resets each interval');
  } finally {
    await db.close();
  }
});

Deno.test('poolStats - a throwing operation is still counted out', async () => {
  const db = await openTestDatabase();
  try {
    const storage = db.storage;
    const timed = (storage as unknown as { timed: Timed }).timed.bind(storage);
    storage.poolStats();
    await assertRejects(() => timed('boom', () => Promise.reject(new Error('boom'))));
    const s = storage.poolStats();
    assertEquals(s.in_flight, 0);
    assertEquals(s.peak_in_flight, 1);
  } finally {
    await db.close();
  }
});

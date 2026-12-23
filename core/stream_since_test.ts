/**
 * parseStreamSince guards the stream `since` cursor before it reaches storage,
 * which parseInt()s it into SQL. A non-numeric value used to arrive there as
 * NaN; every endpoint now answers it with 400 instead.
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { parseStreamSince } from './validation.ts';

Deno.test('parseStreamSince: absent or empty means from the start', () => {
  assertEquals(parseStreamSince(undefined), '0');
  assertEquals(parseStreamSince(null), '0');
  assertEquals(parseStreamSince(''), '0');
});

Deno.test('parseStreamSince: a non-negative integer cursor is accepted', () => {
  assertEquals(parseStreamSince('0'), '0');
  assertEquals(parseStreamSince('12345'), '12345');
  assertEquals(parseStreamSince('007'), '7');
  assertEquals(parseStreamSince(42), '42');
});

Deno.test('parseStreamSince: anything else is refused', () => {
  for (const bad of ['abc', '12abc', '-1', '1.5', ' 1', '1e3', 'NaN', '99999999999999999999']) {
    assertEquals(parseStreamSince(bad), null, `accepted ${JSON.stringify(bad)}`);
  }
  for (const bad of [-1, 1.5, NaN, Infinity, true, {}, []]) {
    assertEquals(parseStreamSince(bad), null, `accepted ${JSON.stringify(bad)}`);
  }
});

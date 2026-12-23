/**
 * Tests for the canonical error-response shape (core/error_response.ts).
 *
 * Guards the invariant behind the Chaplain re-registration flood: an error
 * body's `error` field is ALWAYS a string (never an object), with an optional
 * sibling `code`. The Go discovery client reads `error` as a string; the
 * object-shaped variant broke that parse and masked 429s.
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { errBody } from './error_response.ts';

Deno.test('errBody: error is a string, code omitted when absent', () => {
  const b = errBody('something broke');
  assertEquals(typeof b.error, 'string');
  assertEquals(b.error, 'something broke');
  assertEquals('code' in b, false);
});

Deno.test('errBody: includes code as a sibling string when provided', () => {
  const b = errBody('Rate limit exceeded. Retry after 30s', 'RATE_LIMIT_EXCEEDED');
  assertEquals(b, { error: 'Rate limit exceeded. Retry after 30s', code: 'RATE_LIMIT_EXCEEDED' });
  assertEquals(typeof b.error, 'string');
  assertEquals(typeof b.code, 'string');
});

Deno.test('errBody: empty code is treated as absent (no empty code field)', () => {
  const b = errBody('msg', '');
  assertEquals('code' in b, false);
});

Deno.test('errBody: error is never an object (the regression invariant)', () => {
  for (const b of [errBody('a'), errBody('b', 'CODE')]) {
    if (typeof b.error !== 'string') {
      throw new Error(`error field must be a string, got ${typeof b.error}`);
    }
  }
});

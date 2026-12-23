/**
 * timingSafeEqual compares fixed-length digests of its inputs, so its running
 * time does not depend on the secret's length. It returned early on a length
 * mismatch before, which leaked the configured operator key's length.
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { timingSafeEqual } from './validation.ts';

Deno.test('timingSafeEqual: equal inputs are equal', () => {
  assertEquals(timingSafeEqual('op-key-123', 'op-key-123'), true);
  assertEquals(timingSafeEqual('', ''), true);
});

Deno.test('timingSafeEqual: same length, different content', () => {
  assertEquals(timingSafeEqual('op-key-123', 'op-key-124'), false);
});

Deno.test('timingSafeEqual: different lengths are not equal', () => {
  assertEquals(timingSafeEqual('op-key-123', 'op-key-1234'), false);
  assertEquals(timingSafeEqual('a', ''), false);
});

Deno.test('timingSafeEqual: a prefix of the key is not the key', () => {
  assertEquals(timingSafeEqual('op-key', 'op-key-123'), false);
});

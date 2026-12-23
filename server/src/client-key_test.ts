/**
 * The per-client rate limits key on a salted hash, never the address.
 *
 *   deno test --allow-read --allow-net --allow-env --allow-write server/src/client-key_test.ts
 */

import { assert, assertEquals, assertNotEquals, assertThrows } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import { CLIENT_KEY_PREFIX, clientKeyer, loadClientKeyer } from './client-key.ts';
import { openTestDatabase } from './testing/pglite.ts';
import { RATE_LIMIT_MIN_RETENTION_HOURS } from '../../core/config.ts';

const SECRET = 'a-test-secret-that-is-at-least-32-bytes-long';
const ADDRESS = '203.0.113.7';
const OTHER = '198.51.100.23';
const DAY = new Date('2026-12-21T10:00:00Z');

Deno.test('loadClientKeyer - refuses a missing or short secret, naming the setting and never the value', () => {
  for (const raw of [undefined, '', '   ']) {
    assertThrows(() => loadClientKeyer(raw), Error, 'DS_CLIENT_HASH_SECRET is required');
  }
  const short = 'short-secret-value';
  const err = assertThrows(() => loadClientKeyer(short), Error, 'DS_CLIENT_HASH_SECRET is too short');
  assert(!err.message.includes(short), 'the error must not echo the secret');
});

Deno.test('clientKeyer - one client, one key per day; never the address', async () => {
  const key = loadClientKeyer(SECRET);
  const k = await key(ADDRESS, DAY);
  assert(k.startsWith(CLIENT_KEY_PREFIX));
  assert(!k.includes(ADDRESS), 'the key must not contain the address');
  assertEquals(await key(ADDRESS, new Date('2026-12-21T23:59:59Z')), k, 'the same client the same UTC day keys alike');
  assertNotEquals(await key(OTHER, DAY), k, 'another client keys differently');
  assertNotEquals(await key(ADDRESS, new Date('2026-12-22T00:00:00Z')), k, 'the salt rotates at UTC midnight');
});

Deno.test('clientKeyer - two machines with the same secret count a client under the same key; another secret does not', async () => {
  const enc = new TextEncoder();
  const a = clientKeyer(enc.encode(SECRET));
  const b = clientKeyer(enc.encode(SECRET));
  const c = clientKeyer(enc.encode(SECRET + '-other'));
  assertEquals(await a(ADDRESS, DAY), await b(ADDRESS, DAY));
  assertNotEquals(await a(ADDRESS, DAY), await c(ADDRESS, DAY));
});

Deno.test('rate limits - the limit holds per client, and no stored key contains an address', async () => {
  const db = await openTestDatabase();
  try {
    const key = loadClientKeyer(SECRET);
    const limit = 3;
    const one = await key(ADDRESS);
    const two = await key(OTHER);
    for (let i = 0; i < limit; i++) {
      assert((await db.storage.checkRateLimit(one, 'content-query', limit, 3600)).allowed);
    }
    const refused = await db.storage.checkRateLimit(one, 'content-query', limit, 3600);
    assertEquals(refused.allowed, false, 'the client over its limit is refused');
    assert((await db.storage.checkRateLimit(two, 'content-query', limit, 3600)).allowed, 'another client is not');

    const rows = await db.query<{ domain: string }>('SELECT domain FROM admin_rate_limits');
    assertEquals(rows.length, 2);
    for (const r of rows) {
      assert(!r.domain.includes(ADDRESS) && !r.domain.includes(OTHER), `stored key ${r.domain} holds an address`);
    }
  } finally {
    await db.close();
  }
});

Deno.test('rate limit cleanup - deletes old raw-address rows at once, and other rows after their window plus the margin', async () => {
  const db = await openTestDatabase();
  try {
    await db.exec(`
      INSERT INTO admin_rate_limits (domain, endpoint, window_start, request_count) VALUES
        ('ip:${ADDRESS}', 'stream', date_trunc('hour', NOW()), 4),
        ('client:current', 'stream', date_trunc('hour', NOW()), 4),
        ('client:last-hour', 'stream', date_trunc('hour', NOW()) - INTERVAL '1 hour', 4),
        ('client:stale', 'stream', NOW() - INTERVAL '3 hours', 4),
        ('alice.example.com', 'sites-register', NOW() - INTERVAL '3 hours', 1),
        ('bob.example.com', 'sites-register', date_trunc('hour', NOW()), 1)
    `);
    const deleted = await db.storage.cleanupRateLimits(RATE_LIMIT_MIN_RETENTION_HOURS);
    assertEquals(deleted, 3);
    const left = (await db.query<{ domain: string }>('SELECT domain FROM admin_rate_limits ORDER BY domain')).map((r) => r.domain);
    assertEquals(left, ['bob.example.com', 'client:current', 'client:last-hour']);
  } finally {
    await db.close();
  }
});

Deno.test('index.ts counts and logs a per-client limit under the hash, never the address', async () => {
  const src = await Deno.readTextFile(new URL('./index.ts', import.meta.url));
  assert(!/checkRateLimit\(\s*`ip:/.test(src), 'a limiter key built from the raw address');
  assert(!/checkRateLimit\(\s*getClientIP/.test(src), 'a limiter keyed on getClientIP directly');
  assert(!/logAction\('rate_limit'[^)]*\{\s*ip\b/.test(src), 'a rate-limit refusal logging the raw address');
});

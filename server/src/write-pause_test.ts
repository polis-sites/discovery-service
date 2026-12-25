/**
 * The write pause: every public write is refused while it is on, reads and the
 * admin API are not, and it holds across machines and restarts.
 *
 *   deno test --allow-read --allow-net --allow-env --allow-write server/src/write-pause_test.ts
 */

import { Hono } from 'jsr:@hono/hono@4.13.8';
import { assert, assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import { openTestDatabase } from './testing/pglite.ts';
import { isPublicWrite, PAUSE_CACHE_MS, READ_POSTS, WritePause, type WritePauseState } from './write-pause.ts';

const INDEX = await Deno.readTextFile(new URL('./index.ts', import.meta.url));

/** Every route index.ts declares, as [method, path]. */
const ROUTES = [...INDEX.matchAll(/^app\.(get|post|put|patch|delete)\('([^']+)'/gm)].map((m) => [m[1].toUpperCase(), m[2]]);

const WRITES = [
  '/v1/content',
  '/v1/content/unpublish',
  '/v1/content/unregister',
  '/v1/relationships',
  '/v1/sites',
  '/v1/sites/branched',
  '/v1/sites/keys/rotate',
  '/v1/sites/unregister',
  '/v1/stream',
];

/** The gate over a stand-in for each route, which records that it was reached. */
function service(pause: WritePause) {
  const reached: string[] = [];
  const app = new Hono();
  app.use('*', pause.middleware);
  app.all('*', (c) => {
    reached.push(`${c.req.method} ${c.req.path}`);
    return c.json({ ok: true });
  });
  return { app, reached };
}

Deno.test('write pause - while paused every write route answers 503 without being reached, and every read and the admin API are', async () => {
  const db = await openTestDatabase();
  try {
    const pause = new WritePause(db.storage);
    const { app, reached } = service(pause);
    await pause.pause('flood');
    assert(ROUTES.length > 20, `found only ${ROUTES.length} routes: has their form changed?`);
    const refused: string[] = [];
    for (const [method, path] of ROUTES) {
      const res = await app.request(path, { method });
      if (res.status !== 503) continue;
      refused.push(path);
      assertEquals(res.headers.get('Retry-After'), '300');
      const body = await res.json();
      assertEquals(body.code, 'WRITES_PAUSED');
      assertEquals(typeof body.error, 'string');
      assertEquals(JSON.stringify(body).includes('flood'), false, "the operator's reason is not public");
    }
    // ⛔ A new route shows up here: a write is refused by default, and a POST that only reads belongs in READ_POSTS.
    assertEquals(refused.sort(), WRITES);
    assertEquals(reached.length, ROUTES.length - WRITES.length);
    for (const path of ['/v1/admin/writes/resume', '/v1/admin/block/domain', '/v1/admin/ds-keys/handover']) {
      assertEquals((await app.request(path, { method: 'POST' })).status, 200, path);
    }

    await pause.resume();
    for (const path of WRITES) assertEquals((await app.request(path, { method: 'POST' })).status, 200, path);
  } finally {
    await db.close();
  }
});

Deno.test('write pause - READ_POSTS names only routes that exist, and the gate is ahead of the body and every route', () => {
  for (const path of READ_POSTS) {
    assert(ROUTES.some(([m, p]) => m === 'POST' && p === path), `${path} is not a route`);
    assertEquals(isPublicWrite('POST', path), false);
  }
  const gate = INDEX.indexOf("app.use('*', writePause.middleware)");
  assert(gate > 0 && gate < INDEX.indexOf('// Body size limit'), 'the gate must come before the body is looked at');
  assert(gate < INDEX.indexOf('app.post('), 'the gate must come before every write route');
});

Deno.test('write pause - it reaches another machine within the cache, and one started later at once', async () => {
  const db = await openTestDatabase();
  try {
    let now = 0;
    const here = new WritePause(db.storage);
    const there = new WritePause(db.storage, { now: () => now });
    assertEquals(await there.current(), { paused: false });

    await here.pause('flood');
    await db.migrate(); // what a restart runs; it must not clear the pause
    assertEquals((await here.current()).paused, true);
    now += PAUSE_CACHE_MS;
    assertEquals((await there.current()).paused, true);
    assertEquals((await new WritePause(db.storage).current()).paused, true);

    await here.resume();
    now += PAUSE_CACHE_MS;
    assertEquals((await there.current()).paused, false);
  } finally {
    await db.close();
  }
});

Deno.test('write pause - when the state cannot be read, or is slow, the last one read stands', async () => {
  let now = 0;
  let read: () => Promise<WritePauseState> = () => Promise.resolve({ paused: true, reason: 'flood', since: '' });
  const failures: unknown[] = [];
  const pause = new WritePause({
    getWritePause: () => read(),
    pauseWrites: () => Promise.resolve(),
    resumeWrites: () => Promise.resolve(true),
  }, { now: () => now, readTimeoutMs: 10, failed: (e) => failures.push(e) });
  assertEquals((await pause.current()).paused, true);

  now += PAUSE_CACHE_MS;
  read = () => Promise.reject(new Error('down'));
  assertEquals((await pause.current()).paused, true);
  assertEquals(failures.length, 1);

  now += PAUSE_CACHE_MS;
  read = () => new Promise(() => {});
  assertEquals((await pause.current()).paused, true);
});

Deno.test('write pause - many writes at once read the state once', async () => {
  let reads = 0;
  const pause = new WritePause({
    getWritePause: () => {
      reads++;
      return Promise.resolve({ paused: true, reason: 'flood', since: '' });
    },
    pauseWrites: () => Promise.resolve(),
    resumeWrites: () => Promise.resolve(true),
  });
  await Promise.all(Array.from({ length: 50 }, () => pause.current()));
  assertEquals(reads, 1);
});

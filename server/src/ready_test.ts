/**
 * GET /ready says no when the service can't read its own tables, a connection
 * set to another schema included, and when the database never answers.
 */

import { assertEquals, assertStringIncludes } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import { readyRoutes } from './ready.ts';
import { openTestDatabase } from './testing/pglite.ts';

Deno.test('ready - a connection set to another schema is not ready, and each failure is reported', async () => {
  const db = await openTestDatabase();
  const failures: string[] = [];
  const app = readyRoutes({ check: () => db.storage.ping(), failed: (err) => failures.push(String(err)) });
  try {
    const ok = await app.request('/ready');
    assertEquals([ok.status, await ok.json()], [200, { status: 'ready' }]);
    assertEquals(failures, []);

    await db.exec('CREATE SCHEMA another; SET search_path TO another');
    const no = await app.request('/ready');
    assertEquals(no.status, 503);
    const body = await no.json();
    assertEquals([body.status, body.code], ['not_ready', 'DB_UNAVAILABLE']);
    assertEquals(JSON.stringify(body).includes('ds_registered_sites'), false, 'the public answer names no table');
    assertEquals(failures.length, 1);
    assertStringIncludes(failures[0], 'does not exist');

    await db.exec('SET search_path TO public');
    assertEquals((await app.request('/ready')).status, 200);
  } finally {
    await db.close();
  }
});

Deno.test('ready - a database that never answers is not ready', async () => {
  const failures: string[] = [];
  const app = readyRoutes({ check: () => new Promise(() => {}), failed: (err) => failures.push(String(err)), timeoutMs: 20 });
  assertEquals((await app.request('/ready')).status, 503);
  assertEquals(failures.length, 1);
});

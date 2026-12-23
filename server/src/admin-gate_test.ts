/**
 * The admin gate limits every request, a wrong operator key included.
 *
 *   deno test --allow-read --allow-net --allow-env --allow-write server/src/admin-gate_test.ts
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { Hono, type Context, type Next } from 'jsr:@hono/hono@4.13.8';

import { guardAdmin } from './admin-gate.ts';

const KEY = 'right-key';

function gatedApp(max: number) {
  let seen = 0;
  const app = new Hono();
  guardAdmin(app, {
    limit: () => {
      seen++;
      return Promise.resolve(seen > max ? new Response('{}', { status: 429 }) : null);
    },
    auth: async (c: Context, next: Next) => {
      if (c.req.header('Authorization') !== `Bearer ${KEY}`) return c.json({ error: 'Unauthorized' }, 401);
      await next();
    },
  });
  app.get('/policies', (c) => c.json({ ok: true }));
  return app;
}

Deno.test('a run of wrong operator keys is limited', async () => {
  const app = gatedApp(3);
  const codes: number[] = [];
  for (let i = 0; i < 5; i++) {
    const res = await app.request('/policies', { headers: { Authorization: `Bearer guess-${i}` } });
    codes.push(res.status);
  }
  assertEquals(codes, [401, 401, 401, 429, 429]);
});

Deno.test('the right key passes the gate while under the limit', async () => {
  const app = gatedApp(3);
  const res = await app.request('/policies', { headers: { Authorization: `Bearer ${KEY}` } });
  assertEquals(res.status, 200);
});

Deno.test('the right key is limited too once over it', async () => {
  const app = gatedApp(1);
  await app.request('/policies', { headers: { Authorization: 'Bearer guess' } });
  const res = await app.request('/policies', { headers: { Authorization: `Bearer ${KEY}` } });
  assertEquals(res.status, 429);
});

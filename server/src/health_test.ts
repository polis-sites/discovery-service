/**
 * GET /health: an outside request gets `{status, service}` and nothing more,
 * whatever headers Fly's proxy added; the diagnostics need the operator key.
 *
 *   deno test --allow-read --allow-net --allow-env --allow-write server/src/health_test.ts
 */

import { assertEquals, assertThrows } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import { healthRoutes, parseBuildInfo } from './health.ts';
import { operatorKeyCheck } from './operator-key.ts';

const KEY = 'test-operator-key';

const checkKey = (keys: string | undefined) =>
  operatorKeyCheck({ keys: () => keys, client: () => Promise.resolve('client:test'), refused: () => Promise.resolve() });

function app(keys: string | undefined = KEY) {
  return healthRoutes({
    storage: {
      getSiteCount: () => Promise.resolve(77),
      getStreamHealth: () => Promise.resolve({ event_count: 1571, latest_cursor: '5204', oldest_cursor: '1' }),
      ping: () => Promise.resolve(),
    },
    startedAt: Date.now() - 5000,
    checkKey: checkKey(keys),
  });
}

async function get(headers: Record<string, string>, keys?: string) {
  const res = await app(keys).request('/health', { headers });
  return { status: res.status, json: await res.json() as Record<string, unknown> };
}

const MINIMAL = { status: 'ok', service: 'polis-ds', version: 'unstamped', source: null };

// What Fly's proxy adds to every request from outside. The old handler read
// Fly-Forwarded-Port as "internal", so every outsider got the diagnostics.
const FLY_PROXY_HEADERS = {
  'Fly-Forwarded-Port': '443',
  'Fly-Client-IP': '203.0.113.7',
  'Fly-Request-Id': '01TEST',
  'Via': '1.1 fly.io',
};

Deno.test('an outside request through the Fly proxy gets only status and service', async () => {
  const r = await get(FLY_PROXY_HEADERS);
  assertEquals(r.status, 200);
  assertEquals(r.json, MINIMAL);
});

Deno.test('a request with no headers at all gets only status and service', async () => {
  assertEquals((await get({})).json, MINIMAL);
});

Deno.test('a wrong key, or a key when none is configured, gets only status and service', async () => {
  assertEquals((await get({ Authorization: 'Bearer not-the-key' })).json, MINIMAL);
  assertEquals((await get({ Authorization: KEY })).json, MINIMAL);
  assertEquals((await get({ Authorization: `Bearer ${KEY}` }, '')).json, MINIMAL);
});

Deno.test('the operator key gets the diagnostics, through the proxy or not', async () => {
  for (const extra of [{}, FLY_PROXY_HEADERS]) {
    const r = await get({ ...extra, Authorization: `Bearer ${KEY}` });
    assertEquals(r.status, 200);
    assertEquals(r.json.status, 'ok');
    assertEquals(r.json.service, 'polis-ds');
    assertEquals(r.json.registered_sites, 77);
    assertEquals(r.json.stream, { event_count: 1571, latest_cursor: '5204' });
    assertEquals(typeof r.json.uptime_seconds, 'number');
    assertEquals(typeof r.json.db_latency_ms, 'number');
  }
});

Deno.test('any of several configured keys gets the diagnostics', async () => {
  const r = await get({ Authorization: 'Bearer second' }, 'first, second');
  assertEquals(r.json.registered_sites, 77);
});

// A request presenting a key, right or wrong, is limited; a keyless one never
// reaches the limit, so liveness stays free.
function limitedApp(max: number) {
  let seen = 0;
  return healthRoutes({
    storage: {
      getSiteCount: () => Promise.resolve(77),
      getStreamHealth: () => Promise.resolve({ event_count: 1571, latest_cursor: '5204', oldest_cursor: '1' }),
      ping: () => Promise.resolve(),
    },
    startedAt: Date.now() - 5000,
    checkKey: checkKey(KEY),
    limitKeyed: () => {
      seen++;
      return Promise.resolve(seen > max ? new Response('{}', { status: 429 }) : null);
    },
  });
}

Deno.test('a run of wrong keys on /health is limited', async () => {
  const app = limitedApp(2);
  const codes: number[] = [];
  for (let i = 0; i < 4; i++) {
    codes.push((await app.request('/health', { headers: { Authorization: `Bearer guess-${i}` } })).status);
  }
  assertEquals(codes, [200, 200, 429, 429]);
});

Deno.test('a keyless /health is never limited', async () => {
  const app = limitedApp(0);
  for (let i = 0; i < 5; i++) {
    const res = await app.request('/health', { headers: FLY_PROXY_HEADERS });
    assertEquals(res.status, 200);
    assertEquals(await res.json(), MINIMAL);
  }
});

const TREES = 'core=' + 'a'.repeat(40) + ',schema=' + 'b'.repeat(40) + ',server=' + 'c'.repeat(40);

Deno.test('every caller gets the running version and the source tree hashes a reader can check', async () => {
  const build = parseBuildInfo('0.74.0', TREES);
  const stamped = healthRoutes({
    build,
    storage: {
      getSiteCount: () => Promise.resolve(77),
      getStreamHealth: () => Promise.resolve({ event_count: 1571, latest_cursor: '5204', oldest_cursor: '1' }),
      ping: () => Promise.resolve(),
    },
    startedAt: Date.now(),
    checkKey: checkKey(KEY),
  });
  const want = {
    status: 'ok', service: 'polis-ds', version: '0.74.0',
    source: { core: 'a'.repeat(40), schema: 'b'.repeat(40), server: 'c'.repeat(40) },
  };
  assertEquals(await (await stamped.request('/health', { headers: FLY_PROXY_HEADERS })).json(), want);
  const op = await (await stamped.request('/health', { headers: { Authorization: `Bearer ${KEY}` } })).json();
  assertEquals(op.version, want.version);
  assertEquals(op.source, want.source);
});

Deno.test('parseBuildInfo - unset is unstamped; a malformed stamp is refused, never published', () => {
  assertEquals(parseBuildInfo(undefined, undefined), { version: 'unstamped', source: null });
  assertEquals(parseBuildInfo('', ''), { version: 'unstamped', source: null });
  for (const [v, t] of [
    ['0.74.0', ''],
    ['', TREES],
    ['0.74.0+abc1234', TREES],
    ['0.74.0', 'core=' + 'a'.repeat(40)],
    ['0.74.0', TREES + ',core=' + 'a'.repeat(40)],
    ['0.74.0', TREES.replace('server', 'docs')],
    ['0.74.0', TREES.replace('a'.repeat(40), 'A'.repeat(40))],
  ]) {
    assertThrows(() => parseBuildInfo(v, t), Error);
  }
});

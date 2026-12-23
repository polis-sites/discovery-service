/**
 * What the server does with input before it means anything: how much it reads,
 * what it logs, who counts as one client, and which values it refuses.
 *
 *   deno test --allow-read --allow-net --allow-env server/src/request-input_test.ts
 */

import { assert, assertEquals, assertNotEquals, assertRejects } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import { clientKeyer } from './client-key.ts';
import { domainForLog, logLine, MAX_LOGGED_PARAMS, MAX_LOGGED_TEXT, requestIdFrom } from './middleware/logger.ts';
import { operatorKeyCheck } from './operator-key.ts';
import { parseBatchQuery, parseQueryTime } from './query-input.ts';
import { bodyProblem, BodyTooLargeError, readBodyText } from './request-body.ts';

// ── Bodies ───────────────────────────────────────────────────────────

const CAP = 64 * 1024;

Deno.test('a body over the cap is refused while it is read, with no Content-Length or a false one', async () => {
  for (const headers of [{}, { 'content-length': '10' }] as Array<Record<string, string>>) {
    let sent = 0;
    let cancelled = false;
    const endless = new ReadableStream<Uint8Array>({
      pull(c) {
        sent += 8192;
        c.enqueue(new Uint8Array(8192).fill(0x20));
      },
      cancel() {
        cancelled = true;
      },
    });
    const req = new Request('https://ds.test/v1/content', { method: 'POST', body: endless, headers });
    await assertRejects(() => readBodyText(req, CAP), BodyTooLargeError);
    assert(sent <= CAP + 3 * 8192, `took ${sent} bytes of an endless body`);
    assert(cancelled, 'the rest of the body was left arriving');
  }
});

Deno.test('a body over the cap is refused over a real connection too', async () => {
  const outcomes: string[] = [];
  const server = Deno.serve({ hostname: '127.0.0.1', port: 0, onListen: () => {} }, async (req) => {
    try {
      const text = await readBodyText(req, CAP);
      return new Response(String(text.length));
    } catch (err) {
      outcomes.push((err as Error).name);
      return new Response('too large', { status: 413 });
    }
  });
  const url = `http://127.0.0.1:${server.addr.port}/`;
  let left = 200;
  const body = new ReadableStream<Uint8Array>({
    pull: (c) => left-- > 0 ? c.enqueue(new Uint8Array(65536)) : c.close(),
  });
  // The server may answer before the client has finished sending; either way it stopped reading.
  await fetch(url, { method: 'POST', body }).then((r) => r.body?.cancel()).catch(() => {});
  assertEquals(outcomes, ['BodyTooLargeError']);
  assertEquals(await (await fetch(url, { method: 'POST', body: 'x'.repeat(CAP) })).text(), String(CAP));
  await server.shutdown();
});

Deno.test('text split between chunks is put back together', async () => {
  const bytes = new TextEncoder().encode('{"title":"café ☕"}');
  const body = new ReadableStream<Uint8Array>({
    start(c) {
      for (const b of bytes) c.enqueue(new Uint8Array([b]));
      c.close();
    },
  });
  assertEquals(await readBodyText(new Request('https://ds.test/', { method: 'POST', body }), CAP), '{"title":"café ☕"}');
});

Deno.test('nothing in the server reads a request body another way', async () => {
  for (const dir of ['./', './middleware/']) {
    for await (const e of Deno.readDir(new URL(dir, import.meta.url))) {
      if (!e.isFile || !e.name.endsWith('.ts') || e.name.endsWith('_test.ts') || e.name === 'request-body.ts') continue;
      const src = await Deno.readTextFile(new URL(dir + e.name, import.meta.url));
      const other = /\breq\.(raw\.)?(text|json|arrayBuffer|blob|formData|parseBody|body)\b(?!:)/.exec(src);
      assertEquals(other?.[0], undefined, `${e.name} reads a body itself`);
    }
  }
});

// ── Clients ──────────────────────────────────────────────────────────

Deno.test('an IPv6 client is its /64; IPv4 clients stay apart', async () => {
  const key = clientKeyer(new TextEncoder().encode('a-test-secret-that-is-at-least-32-bytes-long'));
  assertEquals(await key('2a09:8280:1:2::1'), await key('2a09:8280:1:2:ffff:ffff:ffff:ffff'));
  assertNotEquals(await key('2a09:8280:1:2::1'), await key('2a09:8280:1:3::1'));
  assertNotEquals(await key('203.0.113.7'), await key('203.0.113.8'));
  assertEquals(await key('::ffff:cb00:7107'), await key('203.0.113.7'), 'one IPv4 client written two ways');
});

// ── Operator keys ────────────────────────────────────────────────────

Deno.test('wrong operator keys are recorded without the key, and have a ceiling across clients that never locks the operator out', async () => {
  const recorded: Array<{ client: string; keep: boolean }> = [];
  let now = Date.parse('2026-12-22T10:00:00Z');
  const check = operatorKeyCheck({
    keys: () => 'the-right-key',
    client: (req) => Promise.resolve(req.headers.get('X-Test-Client')!),
    refused: (_req, client, keep) => {
      recorded.push({ client, keep });
      return Promise.resolve();
    },
    ceiling: 3,
    now: () => now,
  });
  const ask = (client: string, key?: string) =>
    check(new Request('https://ds.test/v1/admin/policies', {
      headers: { 'X-Test-Client': client, ...(key !== undefined && { Authorization: `Bearer ${key}` }) },
    }));

  assertEquals(await ask('a'), { valid: false });
  assertEquals(recorded, [], 'a request with no key is not a guess');

  for (const c of ['a', 'b', 'c']) assertEquals(await ask(c, 'wrong'), { valid: false });
  assertEquals(recorded.map((r) => r.keep), [true, true, true]);

  // Over the ceiling: a client that guessed is refused unread, even with the right key.
  assertEquals(await ask('a', 'the-right-key'), { valid: false, blocked: true });
  // A new guesser gets one try, logged and not kept.
  assertEquals(await ask('d', 'wrong'), { valid: false });
  assertEquals(recorded.at(-1), { client: 'd', keep: false });
  assertEquals(await ask('d', 'wrong'), { valid: false, blocked: true });
  // The operator, who never guessed, is answered throughout.
  assertEquals((await ask('operator', 'the-right-key')).valid, true);

  now += 3_600_000;
  assertEquals((await ask('a', 'the-right-key')).valid, true);
});

// ── Log fields ───────────────────────────────────────────────────────

Deno.test('a request id and a claimed domain are logged only in their own shape', () => {
  assertEquals(requestIdFrom('6e1f2c1e-0b7e-4d5a-9f43-1c2d3e4f5a6b'), '6e1f2c1e-0b7e-4d5a-9f43-1c2d3e4f5a6b');
  for (const bad of [undefined, '', 'a b', 'x"}\n{"source":"admin"', 'x'.repeat(65)]) {
    assert(/^[0-9a-f-]{36}$/.test(requestIdFrom(bad)), String(bad));
  }
  assertEquals(domainForLog('Alice.polis.pub'), 'alice.polis.pub');
  assertEquals(domainForLog(undefined), undefined);
  for (const bad of ['alice.polis.pub@evil.com', 'x'.repeat(300), 'a\nb.com', '10.0.0.1']) assertEquals(domainForLog(bad), 'invalid');
});

Deno.test('a caller cannot choose how long a log line is', () => {
  const line = logLine({ action: 'x', params: { type: 't'.repeat(50_000), nested: { url: 'u'.repeat(50_000) }, n: 1 } });
  assert(line.length < 3 * MAX_LOGGED_TEXT, String(line.length));
  assertEquals(JSON.parse(line).params.n, 1);
  for (const type of [Array(100).fill('t'.repeat(600)), { ['k'.repeat(50_000)]: 1 }]) {
    assert(logLine({ action: 'x', params: { type } }).length < MAX_LOGGED_PARAMS, 'a list, or a long name');
  }
  assertEquals(logLine({ url: 'https://alice.example.org/x.md' }), '{"url":"https://alice.example.org/x.md"}');
});

// ── Query values ─────────────────────────────────────────────────────

Deno.test('a batch query of the wrong kind is refused, naming what is wrong', () => {
  for (const [q, field] of [
    [null, 'object'], ['x', 'object'], [[], 'object'],
    [{ since: 'x' }, '.since'],
    [{ limit: -1 }, '.limit'], [{ limit: 1.5 }, '.limit'], [{ limit: 'ten' }, '.limit'], [{ limit: NaN }, '.limit'],
    [{ types: 'pub.polis.post.published' }, '.types'], [{ types: [1] }, '.types'], [{ actors: { a: 1 } }, '.actors'],
    [{ targetDomain: 7 }, '.targetDomain'],
  ] as Array<[unknown, string]>) {
    const r = parseBatchQuery(q, 500);
    assert('error' in r && r.error.includes(field), `${JSON.stringify(q)}: ${JSON.stringify(r)}`);
  }
  const ok = parseBatchQuery({ since: '5', limit: 9999, types: ['a'] }, 500);
  assert(!('error' in ok));
  assertEquals([ok.since, ok.limit, ok.types, ok.actors], ['5', 500, ['a'], undefined]);
  const bare = parseBatchQuery({ limit: 0, actors: null }, 500);
  assert(!('error' in bare));
  assertEquals([bare.limit, bare.actors], [500, undefined], 'what older clients send still means the default');
});

Deno.test('created_after must be a time', () => {
  assertEquals(parseQueryTime('2026-12-22T10:00:00Z'), '2026-12-22T10:00:00.000Z');
  assertEquals(parseQueryTime('2026-12-22'), '2026-12-22T00:00:00.000Z');
  assertEquals(parseQueryTime(undefined), undefined);
  for (const bad of ['yesterday', '2026-13-45', '1', "2026-12-22' OR 1=1"]) assertEquals(parseQueryTime(bad), null, bad);
});

Deno.test('a body that is no object, holds a NUL, or pads a signature is refused before it is read', () => {
  for (const bad of [null, 5, true, 'x', { a: 'b\0' }, { a: [{ 'k\0': 1 }] }, { a: '\ud800' }, { '\udc00': 1 }]) assert(bodyProblem(bad, 2048) !== null, JSON.stringify(bad));
  assert(bodyProblem({ signature: 'x'.repeat(2049) }, 2048) !== null);
  assert(bodyProblem({ handover: { transition_sig: 'x'.repeat(2049) } }, 2048) !== null);
  assertEquals(bodyProblem({ signature: 'x'.repeat(2048), metadata: { title: 'x'.repeat(4000), emoji: '🙂', n: null } }, 2048), null);
  let deep: unknown = 1;
  for (let i = 0; i < 30_000; i++) deep = [deep];
  assertEquals(bodyProblem({ deep }, 2048), null, 'however deep it nests');
});

Deno.test('a year Postgres has no date for is refused', () => {
  assertEquals(parseQueryTime('0000-01-01'), null);
  assertEquals(parseQueryTime('0001-01-01'), '0001-01-01T00:00:00.000Z');
});

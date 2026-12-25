/**
 * What the DS will connect to when a site names the address.
 *
 *   deno test --allow-net --allow-read --allow-env core/outbound_test.ts
 */

import { assert, assertEquals, assertRejects, assertThrows } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import { registerSite } from './handlers/sites.ts';
import {
  checkedURL,
  fetchFromSite,
  isPublicAddress,
  OutboundRefusedError,
  publicAddresses,
  requestAddress,
  setOutboundStub,
} from './outbound.ts';
import type { StorageAdapter } from './storage.ts';
import { selfSigned } from './testing/tls.ts';
import { clearWellKnownCache, getLogCallback, setLogCallback } from './validation.ts';

const never = () => new AbortController().signal;

Deno.test('outbound - only a public address is public', () => {
  for (const a of ['104.20.23.154', '9.9.9.9', '172.32.0.1', '2606:4700::1', '2a09:8280:1::d4:7aee:0']) {
    assert(isPublicAddress(a), a);
  }
  for (const a of [
    '127.0.0.1', '10.0.0.1', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254', '0.0.0.0', '100.64.0.1',
    '224.0.0.1', '255.255.255.255', '198.18.0.1',
    '::1', '::', 'fd00::1', 'fdaa:0:1::3', 'fc00::1', 'fe80::1', 'ff02::1', '::ffff:10.0.0.1', '::ffff:0a00:0001',
    '64:ff9b::a00:1', '2002:0a00:0001::1', '2001:db8::1', '2001::1',
    'fe80::1%eth0', 'localhost', '', '1.2.3',
  ]) {
    assert(!isPublicAddress(a), a);
  }
});

Deno.test('outbound - a name with any private address is refused, whatever else it resolves to', async () => {
  for (const answers of [['10.0.0.1'], ['104.20.23.154', '127.0.0.1'], ['2606:4700::1', 'fdaa::3']]) {
    await assertRejects(() => publicAddresses('site.polis.pub', never(), () => Promise.resolve(answers)), OutboundRefusedError);
  }
  await assertRejects(() => publicAddresses('site.polis.pub', never(), () => Promise.resolve([])), Error, 'no address');
  assertEquals(
    await publicAddresses('site.polis.pub', never(), () => Promise.resolve(['2606:4700::1', '104.20.23.154'])),
    ['104.20.23.154', '2606:4700::1'],
  );
});

Deno.test('outbound - only a plain https address on a public name is asked', () => {
  for (const url of [
    'http://site.polis.pub/', 'https://site.polis.pub:8443/', 'https://user@site.polis.pub/', 'https://10.0.0.1/',
    'https://[fdaa::3]/', 'https://0x7f000001/', 'https://2130706433/', 'https://localhost/', 'https://polis-ds.internal/',
    'https://intranet/', 'file:///etc/passwd', 'nonsense',
  ]) {
    assertThrows(() => checkedURL(url), OutboundRefusedError, undefined, url);
  }
  assertEquals(checkedURL('/two', 'https://site.polis.pub/one').href, 'https://site.polis.pub/two');
});

Deno.test('outbound - a redirect is held to the same rules, and followed only so far', async () => {
  const redirect = (to: string) => new Response(null, { status: 302, headers: { location: to } });
  const asked: string[] = [];
  let answer: (url: string) => Response = () => new Response('ok');
  setOutboundStub((url) => {
    asked.push(url);
    return Promise.resolve(answer(url));
  });
  try {
    for (const to of [
      'http://polis-ds.internal:8080/', 'https://169.254.169.254/latest/meta-data', 'https://localhost/', 'https://[::1]/',
      'http://site.polis.pub/', 'https://site.polis.pub:22/',
    ]) {
      asked.length = 0;
      answer = () => redirect(to);
      await assertRejects(() => fetchFromSite('https://site.polis.pub/x', { timeoutMs: 5000 }), OutboundRefusedError, undefined, to);
      assertEquals(asked, ['https://site.polis.pub/x'], `${to} was asked`);
    }

    answer = (url) => url.includes('www.') ? new Response('ok') : redirect('https://www.polis.pub/x');
    assertEquals(await (await fetchFromSite('https://site.polis.pub/x', { timeoutMs: 5000 })).text(), 'ok');

    asked.length = 0;
    answer = () => redirect('https://site.polis.pub/again');
    await assertRejects(() => fetchFromSite('https://site.polis.pub/x', { timeoutMs: 5000 }), OutboundRefusedError, 'too many');
    assertEquals(asked.length, 4);
  } finally {
    setOutboundStub(null);
  }
});

Deno.test('outbound - the connection goes to the address given, and the certificate must be for the name', async () => {
  const seen: string[] = [];
  const { cert, key } = await selfSigned('site.polis.pub');
  const stop = new AbortController();
  const server = Deno.serve({ hostname: '127.0.0.1', port: 0, cert, key, signal: stop.signal, onListen: () => {} }, (req) => {
    seen.push(req.headers.get('host') ?? '');
    return new URL(req.url).pathname === '/slow' ? new Promise<Response>(() => {}) : Response.json({ ok: true });
  });
  const { port } = server.addr;
  try {
    // site.polis.pub is not this machine: only the address decides where it connects.
    const res = await requestAddress(new URL('https://site.polis.pub/x'), '127.0.0.1', {}, never(), port, cert);
    assertEquals([res.status, await res.json()], [200, { ok: true }]);
    assertEquals(seen, ['site.polis.pub']);

    await assertRejects(() => requestAddress(new URL('https://other.polis.pub/x'), '127.0.0.1', {}, never(), port, cert));
    await assertRejects(() => requestAddress(new URL('https://site.polis.pub/x'), '127.0.0.1', {}, AbortSignal.timeout(5000), port), Error);
    assertEquals(seen.length, 1, 'a request was sent over a connection that failed its certificate check');

    await assertRejects(() => requestAddress(new URL('https://site.polis.pub/slow'), '127.0.0.1', {}, AbortSignal.timeout(200), port, cert));
  } finally {
    stop.abort();
    await server.finished;
  }
});

Deno.test('a failed fetch tells the caller nothing about the target, and the log everything', async () => {
  const logs: Array<{ action: string; params: Record<string, unknown> }> = [];
  const prev = getLogCallback();
  setLogCallback((_s, action, params) => logs.push({ action, params }));
  const errors = new Set<string>();
  try {
    for (const answer of [
      () => Promise.resolve(new Response('<!DOCTYPE html><title>Internal console</title>')),
      () => Promise.resolve(new Response('no', { status: 403 })),
      () => Promise.reject(new Error('connection refused by 10.1.2.3')),
    ]) {
      clearWellKnownCache();
      setOutboundStub(answer);
      const r = await registerSite({ getOperatorPolicies: () => Promise.resolve([]) } as unknown as StorageAdapter, {
        version: 1, action: 'register', domain: 'site.polis.pub', signature: 'x', timestamp: new Date().toISOString(),
      }, 'k', 'https://ds.polis.pub');
      assert('error' in r);
      assertEquals(r.status, 400);
      errors.add(r.error);
    }
  } finally {
    setOutboundStub(null);
    clearWellKnownCache();
    setLogCallback(prev ?? (() => {}));
  }
  assertEquals(errors.size, 1, `the answer differs by what the target did: ${[...errors].join(' | ')}`);
  const reasons = logs.filter((l) => l.action === 'public_key_fetch_failed').map((l) => String(l.params.error));
  assertEquals(reasons.length, 3);
  assert(reasons[0].includes('DOCTYPE') && reasons[1].includes('403') && reasons[2].includes('10.1.2.3'), reasons.join(' | '));
});

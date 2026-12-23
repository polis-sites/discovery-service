/**
 * Polis Discovery Service - Wake Callback Tests
 */

import {
  assertEquals,
} from 'https://deno.land/std@0.224.0/assert/mod.ts';

import {
  wakeDomain,
  setWakeEnabled,
  setWakeLogger,
  cleanupWakeRateLimits,
  _internals,
} from './wake.ts';
import { setOutboundStub } from './outbound.ts';

/** Answer the wake's requests from the test. */
function mockFetch(fn: (url: string) => Promise<Response>): () => void {
  setOutboundStub(fn);
  return () => setOutboundStub(null);
}

Deno.test('wake: rate limiting - second call within 30s is skipped', async () => {
  const calls: string[] = [];
  const restore = mockFetch(async (url) => {
    calls.push(String(url));
    return new Response('ok', { status: 200 });
  });

  // Reset state
  _internals.rateLimits.clear();
  setWakeEnabled(true);

  try {
    wakeDomain('example.com');
    wakeDomain('example.com'); // Should be rate-limited

    // Wait for the async fetch to complete
    await new Promise(r => setTimeout(r, 100));

    assertEquals(calls.length, 1, 'Only one fetch call should have been made');
    assertEquals(calls[0], 'https://example.com/v1/wake');
  } finally {
    restore();
    _internals.rateLimits.clear();
  }
});

Deno.test('wake: correct URL format', async () => {
  const calls: { url: string }[] = [];
  const restore = mockFetch(async (url) => {
    calls.push({ url });
    return new Response('ok', { status: 200 });
  });

  _internals.rateLimits.clear();
  setWakeEnabled(true);

  try {
    wakeDomain('my-site.example.org');

    await new Promise(r => setTimeout(r, 100));

    assertEquals(calls.length, 1);
    assertEquals(calls[0].url, 'https://my-site.example.org/v1/wake');
  } finally {
    restore();
    _internals.rateLimits.clear();
  }
});

Deno.test('wake: failure tolerance - fetch error does not throw', async () => {
  const errors: string[] = [];
  const restore = mockFetch(async () => {
    throw new Error('connection refused');
  });

  _internals.rateLimits.clear();
  setWakeEnabled(true);
  setWakeLogger((_source, _action, params, result) => {
    if (result === 'error') {
      errors.push(params.domain as string);
    }
  });

  try {
    // This should NOT throw
    wakeDomain('unreachable.example.com');

    await new Promise(r => setTimeout(r, 100));

    // Error was logged, not thrown
    assertEquals(errors.length, 1);
    assertEquals(errors[0], 'unreachable.example.com');
  } finally {
    restore();
    _internals.rateLimits.clear();
    setWakeLogger(undefined as unknown as Parameters<typeof setWakeLogger>[0]);
  }
});

Deno.test('wake: cleanup prunes stale entries', () => {
  _internals.rateLimits.clear();

  // Add an entry with a timestamp 120 seconds ago (well past the 60s cutoff)
  _internals.rateLimits.set('stale.example.com', Date.now() - 120_000);
  // Add a fresh entry
  _internals.rateLimits.set('fresh.example.com', Date.now());

  cleanupWakeRateLimits();

  assertEquals(_internals.rateLimits.has('stale.example.com'), false, 'Stale entry should be pruned');
  assertEquals(_internals.rateLimits.has('fresh.example.com'), true, 'Fresh entry should remain');

  _internals.rateLimits.clear();
});

Deno.test('wake: killswitch disables all calls', async () => {
  const calls: string[] = [];
  const restore = mockFetch(async (url) => {
    calls.push(String(url));
    return new Response('ok', { status: 200 });
  });

  _internals.rateLimits.clear();
  setWakeEnabled(false);

  try {
    wakeDomain('example.com');

    await new Promise(r => setTimeout(r, 100));

    assertEquals(calls.length, 0, 'No fetch calls should be made when disabled');
  } finally {
    restore();
    setWakeEnabled(true);
    _internals.rateLimits.clear();
  }
});

// SSRF regression guard (2026-05-18). wakeDomain MUST reject
// unsafe domain targets before issuing any outbound fetch. Pre-fix
// a tenant-published comment with `in_reply_to:
// "https://169.254.169.254/..."` flowed through extractDomain into
// wakeDomain, which then fetched Fly's internal metadata mesh.
Deno.test('wake: SSRF defense — rejects cloud metadata IP', async () => {
  const calls: string[] = [];
  const restore = mockFetch(async (url) => {
    calls.push(String(url));
    return new Response('ok', { status: 200 });
  });

  _internals.rateLimits.clear();
  setWakeEnabled(true);

  try {
    wakeDomain('169.254.169.254');

    // Give any (errant) async fetch time to complete.
    await new Promise(r => setTimeout(r, 100));

    assertEquals(calls.length, 0, 'SSRF regression: wakeDomain MUST NOT fetch the cloud metadata IP');
  } finally {
    restore();
    _internals.rateLimits.clear();
  }
});

Deno.test('wake: SSRF defense — rejects localhost', async () => {
  const calls: string[] = [];
  const restore = mockFetch(async (url) => {
    calls.push(String(url));
    return new Response('ok', { status: 200 });
  });

  _internals.rateLimits.clear();
  setWakeEnabled(true);

  try {
    wakeDomain('localhost');
    await new Promise(r => setTimeout(r, 100));
    assertEquals(calls.length, 0, 'wakeDomain must not fetch localhost');
  } finally {
    restore();
    _internals.rateLimits.clear();
  }
});

Deno.test('wake: SSRF defense — rejects .internal TLD', async () => {
  const calls: string[] = [];
  const restore = mockFetch(async (url) => {
    calls.push(String(url));
    return new Response('ok', { status: 200 });
  });

  _internals.rateLimits.clear();
  setWakeEnabled(true);

  try {
    wakeDomain('polis-ds.internal');
    await new Promise(r => setTimeout(r, 100));
    assertEquals(calls.length, 0, 'wakeDomain must not fetch .internal hosts (Fly mesh)');
  } finally {
    restore();
    _internals.rateLimits.clear();
  }
});

Deno.test('wake: SSRF defense — happy path public domain still works', async () => {
  const calls: string[] = [];
  const restore = mockFetch(async (url) => {
    calls.push(String(url));
    return new Response('ok', { status: 200 });
  });

  _internals.rateLimits.clear();
  setWakeEnabled(true);

  try {
    wakeDomain('alice.polis.pub');
    await new Promise(r => setTimeout(r, 100));
    assertEquals(calls.length, 1, 'public domain should still resolve to a fetch');
    assertEquals(calls[0], 'https://alice.polis.pub/v1/wake');
  } finally {
    restore();
    _internals.rateLimits.clear();
  }
});

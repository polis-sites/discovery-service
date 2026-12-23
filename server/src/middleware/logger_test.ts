/**
 * The request log names the caller's software and never its address.
 */

import { assert, assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { Hono } from 'jsr:@hono/hono@4.13.8';
import { MAX_LOGGED_AGENT, requestLoggerMiddleware, userAgentForLog } from './logger.ts';

async function logRowFor(headers: Record<string, string>): Promise<Record<string, unknown>> {
  const app = new Hono();
  app.use('*', requestLoggerMiddleware);
  app.get('/v1/sites/public-key', (c) => c.json({ ok: true }));

  const lines: string[] = [];
  const original = console.log;
  console.log = (line: string) => lines.push(line);
  try {
    await app.request('/v1/sites/public-key', { headers });
  } finally {
    console.log = original;
  }
  assertEquals(lines.length, 1);
  return JSON.parse(lines[0]);
}

Deno.test('request log - carries the caller\'s user agent', async () => {
  const row = await logRowFor({ 'User-Agent': 'polis-judge' });
  assertEquals(row.source, 'http');
  assertEquals(row.agent, 'polis-judge');
});

Deno.test('request log - no user agent, no agent field', async () => {
  const row = await logRowFor({});
  assertEquals('agent' in row, false);
});

Deno.test('request log - carries no client address', async () => {
  const row = await logRowFor({
    'User-Agent': 'polis-fleet-canary',
    'Fly-Client-IP': '203.0.113.9',
    'X-Forwarded-For': '203.0.113.9',
    'CF-Connecting-IP': '203.0.113.9',
  });
  assert(!JSON.stringify(row).includes('203.0.113.9'), `an address reached the log: ${JSON.stringify(row)}`);
  for (const key of ['ip', 'client_ip', 'remote_addr', 'forwarded_for']) {
    assertEquals(key in row, false, key);
  }
});

Deno.test('userAgentForLog - bounded at 256 bytes, never splitting a character', () => {
  assertEquals(MAX_LOGGED_AGENT, 256);
  assertEquals(userAgentForLog('  curl/8.5  '), 'curl/8.5');
  assertEquals(userAgentForLog(undefined), '');

  const long = userAgentForLog('a'.repeat(1000));
  assertEquals(long, 'a'.repeat(256) + '…');

  // 255 ASCII bytes then a 3-byte character straddling the bound: cut before it.
  const straddle = userAgentForLog('a'.repeat(255) + '€€');
  assertEquals(straddle, 'a'.repeat(255) + '…');
  assert(!straddle.includes('\uFFFD'));
});

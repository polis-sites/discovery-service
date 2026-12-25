/**
 * ds.polis.pub is behind Cloudflare, so the peer Fly reports is a Cloudflare
 * edge. CF-Connecting-IP names the visitor and is believed only from a
 * Cloudflare peer. Mirrors polis's webapp/internal/server/cloudflare_test.go.
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { parseIP } from './ip.ts';
import { getClientIP } from './validation.ts';

function req(headers: Record<string, string>): Request {
  return new Request('https://ds.polis.pub/v1/stream', { headers });
}

const VISITOR = '203.0.113.9';
const cases: Array<[string, Record<string, string>, string]> = [
  ['Cloudflare peer names the visitor', { 'fly-client-ip': '162.158.63.120', 'cf-connecting-ip': VISITOR }, VISITOR],
  ['spoof from a non-Cloudflare peer is ignored', { 'fly-client-ip': '198.51.100.7', 'cf-connecting-ip': VISITOR }, '198.51.100.7'],
  ['Cloudflare peer with no header stays the peer', { 'fly-client-ip': '104.23.190.92' }, '104.23.190.92'],
  ['Cloudflare peer with a garbage header stays the peer', { 'fly-client-ip': '104.23.190.92', 'cf-connecting-ip': 'not-an-ip' }, '104.23.190.92'],
  ['IPv6 Cloudflare peer and IPv6 visitor', { 'fly-client-ip': '2606:4700::1', 'cf-connecting-ip': '2001:db8::5' }, '2001:db8::5'],
  ['Cloudflare peer via rightmost X-Forwarded-For', { 'x-forwarded-for': '1.2.3.4, 172.69.122.181', 'cf-connecting-ip': VISITOR }, VISITOR],
  ['attacker-chosen leftmost X-Forwarded-For is never the peer', { 'x-forwarded-for': '162.158.0.1, 198.51.100.7', 'cf-connecting-ip': VISITOR }, '198.51.100.7'],
  ['no address at all', {}, 'unknown'],
];

for (const [name, headers, want] of cases) {
  Deno.test(`getClientIP: ${name}`, () => {
    assertEquals(getClientIP(req(headers)), want);
  });
}

Deno.test('getClientIP: the Cloudflare edges seen in production logs are recognised', () => {
  for (const edge of ['104.23.190.92', '162.158.63.120', '172.70.108.20', '172.69.122.181', '104.23.253.3']) {
    assertEquals(getClientIP(req({ 'fly-client-ip': edge, 'cf-connecting-ip': VISITOR })), VISITOR, edge);
  }
});

Deno.test('parseIP: valid and invalid addresses', () => {
  for (const ok of ['0.0.0.0', '255.255.255.255', '::1', '2606:4700::1', '2001:db8:0:0:0:0:0:5', '::']) {
    assertEquals(parseIP(ok) !== null, true, ok);
  }
  for (const bad of ['', '256.1.1.1', '1.2.3', 'abc', '1::2::3', '12345::', 'g::1', '1.2.3.4.5']) {
    assertEquals(parseIP(bad), null, bad);
  }
});

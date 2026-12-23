/**
 * Polis Discovery Service - requests to sites
 *
 * The one way the DS sends a request to an address somebody else chose: a
 * site's domain names the host, and its owner decides what that name resolves
 * to and where it redirects. Without care, either could point the DS at its own
 * network: a loopback service, a cloud metadata address, or another app on the
 * host's private network.
 *
 * So for each request, and again for each redirect:
 *
 *   1. the URL must be https, on the usual port, with a plain public name;
 *   2. the name is resolved here, and refused if ANY address it gives is not a
 *      public one;
 *   3. the connection is made to an address that was just checked, not to the
 *      name. ⛔ `fetch(url)` would resolve the name a second time, and a name
 *      can answer differently the second time (DNS rebinding). The certificate
 *      is still checked against the name.
 *
 * ⚠️ `node:https` rather than `fetch` because only it takes the address and the
 * certificate's name separately. Deno's `fetch` has no such setting.
 */

import dns from 'node:dns/promises';
import https from 'node:https';
import type { IncomingMessage } from 'node:http';
import { Readable } from 'node:stream';

import { parseIP } from './ip.ts';
import { validateDomainSafety } from './validation.ts';

/** The most redirects followed for one request. */
const MAX_REDIRECTS = 3;

/** The most addresses tried for one name. */
const MAX_ADDRESSES = 3;

/** A request the DS would not make. Its message is for the log, never for a caller. */
export class OutboundRefusedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OutboundRefusedError';
  }
}

export interface OutboundOptions {
  timeoutMs: number;
  headers?: Record<string, string>;
  /** Redirects to follow; 3 unless told otherwise. */
  maxRedirects?: number;
}

// ============================================================================
// ADDRESSES
// ============================================================================

function range(cidr: string): [bigint, number, 4 | 6] {
  const [addr, bits] = cidr.split('/');
  const parsed = parseIP(addr);
  if (!parsed) throw new Error(`bad range ${cidr}`);
  return [parsed[0], Number(bits), parsed[1]];
}

/** IPv4 ranges that are not the public internet (IANA's special-purpose registry). */
const V4_NOT_PUBLIC = [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24',
  '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
  '224.0.0.0/4', '240.0.0.0/4',
].map(range);

/**
 * The only IPv6 range in public use. Everything outside it is refused: loopback,
 * link-local, unique-local (fd00::/8, which holds Fly's private network),
 * multicast, and an IPv4 address written as IPv6.
 */
const V6_PUBLIC = range('2000::/3');

/** Inside 2000::/3 and still not public hosts: Teredo and other protocol use, documentation, 6to4. */
const V6_NOT_PUBLIC = ['2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20'].map(range);

function within(ip: [bigint, 4 | 6], [net, bits, version]: [bigint, number, 4 | 6]): boolean {
  if (ip[1] !== version) return false;
  const shift = BigInt((version === 4 ? 32 : 128) - bits);
  return (ip[0] >> shift) === (net >> shift);
}

/** Whether an address is on the public internet. Anything that does not parse is not. */
export function isPublicAddress(address: string): boolean {
  const ip = parseIP(address);
  if (!ip) return false;
  if (ip[1] === 4) return !V4_NOT_PUBLIC.some((r) => within(ip, r));
  return within(ip, V6_PUBLIC) && !V6_NOT_PUBLIC.some((r) => within(ip, r));
}

/** Looks a name up. Swapped in tests. */
export type Resolver = (host: string, signal: AbortSignal) => Promise<string[]>;

/** The system's own resolver, the one `fetch` would use. It takes no signal, so the time limit is raced against it. */
const resolveWithSystem: Resolver = (host, signal) =>
  new Promise((resolve, reject) => {
    const expired = () => reject(signal.reason);
    signal.addEventListener('abort', expired, { once: true });
    // The trailing dot: the whole name, never with the machine's search domain added.
    dns.lookup(`${host}.`, { all: true, verbatim: true })
      .then((found) => resolve(found.map((a) => a.address)), reject)
      .finally(() => signal.removeEventListener('abort', expired));
  });

/** The addresses to try for a name, every one of them public, or an error. */
export async function publicAddresses(host: string, signal: AbortSignal, resolve: Resolver = resolveWithSystem): Promise<string[]> {
  const addresses = await resolve(host, signal);
  signal.throwIfAborted();
  if (addresses.length === 0) throw new Error(`${host} has no address`);
  const refused = addresses.find((a) => !isPublicAddress(a));
  if (refused !== undefined) {
    throw new OutboundRefusedError(`${host} resolves to ${refused}, which is not a public address`);
  }
  // IPv4 first: they are tried in turn, and an IPv6 path that leads nowhere would
  // use up the time before the other was reached.
  const v6 = (a: string) => a.includes(':') ? 1 : 0;
  return addresses.toSorted((a, b) => v6(a) - v6(b)).slice(0, MAX_ADDRESSES);
}

// ============================================================================
// THE REQUEST
// ============================================================================

/** The URL, if it is one the DS may ask; an error otherwise. */
export function checkedURL(raw: string, base?: string): URL {
  let url: URL;
  try {
    url = new URL(raw, base);
  } catch {
    throw new OutboundRefusedError('not a URL');
  }
  if (url.protocol !== 'https:' || url.port !== '' || url.username !== '' || url.password !== '') {
    throw new OutboundRefusedError(`${url.protocol}//${url.host} is not a plain https address`);
  }
  const safety = validateDomainSafety(url.hostname);
  if (!safety.safe) throw new OutboundRefusedError(`${url.hostname}: ${safety.reason}`);
  return url;
}

/** One GET to one address. The certificate must be for the URL's name. */
export function requestAddress(
  url: URL,
  address: string,
  headers: Record<string, string>,
  signal: AbortSignal,
  port = 443,
  ca?: string,
): Promise<Response> {
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: address,
      port,
      servername: url.hostname,
      path: url.pathname + url.search,
      method: 'GET',
      agent: false,
      signal,
      ...(ca && { ca }),
      headers: {
        'User-Agent': 'polis-discovery-service',
        // The body is read as it comes: nothing here inflates one.
        'Accept-Encoding': 'identity',
        ...headers,
        Host: url.host,
      },
    }, (res: IncomingMessage) => {
      const status = res.statusCode ?? 0;
      const kept = new Headers();
      for (const name of ['content-length', 'content-type', 'location']) {
        const value = res.headers[name];
        if (typeof value === 'string') kept.set(name, value);
      }
      if (status < 200 || status > 599) {
        res.destroy();
        reject(new Error(`unusable status ${status}`));
        return;
      }
      if ([204, 205, 304].includes(status)) {
        res.destroy();
        resolve(new Response(null, { status, headers: kept }));
        return;
      }
      resolve(new Response(Readable.toWeb(res) as unknown as ReadableStream<Uint8Array>, { status, headers: kept }));
    });
    req.on('error', reject);
    req.end();
  });
}

let _stub: ((url: string) => Promise<Response>) | null = null;

/** Tests only: answer every request from here instead of the network. null restores the network. */
export function setOutboundStub(stub: ((url: string) => Promise<Response>) | null): void {
  _stub = stub;
}

async function getOnce(url: URL, headers: Record<string, string>, signal: AbortSignal): Promise<Response> {
  if (_stub) return await _stub(url.href);
  let failure: unknown;
  for (const address of await publicAddresses(url.hostname, signal)) {
    try {
      return await requestAddress(url, address, headers, signal);
    } catch (err) {
      if (signal.aborted) throw err;
      failure = err;
    }
  }
  throw failure;
}

/**
 * GET an https URL on a site. The time limit covers everything, the body
 * included. Every error's message is for the log: it can describe what the
 * target is or answered, which is not the caller's to know.
 */
export async function fetchFromSite(rawURL: string, opts: OutboundOptions): Promise<Response> {
  const signal = AbortSignal.timeout(opts.timeoutMs);
  const maxRedirects = opts.maxRedirects ?? MAX_REDIRECTS;
  let url = checkedURL(rawURL);
  for (let followed = 0; ; followed++) {
    const response = await getOnce(url, opts.headers ?? {}, signal);
    const location = response.headers.get('location');
    if (![301, 302, 303, 307, 308].includes(response.status) || location === null) return response;
    await response.body?.cancel().catch(() => {});
    if (followed >= maxRedirects) throw new OutboundRefusedError(`${url.hostname} redirects too many times`);
    url = checkedURL(location, url.href);
  }
}

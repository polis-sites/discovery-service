/**
 * Polis Discovery Service - Pure Validation Functions
 *
 * Validation logic, with no database in it.
 * Crypto operations use @noble/ed25519 (works in Deno and Node).
 */

import type {
  ValidationResult,
  ContentRegisterPayload,
  RelationshipUpdatePayload,
} from './types.ts';

import { DEFAULT_CONFIG, type SizeLimits, type Timeouts } from './config.ts';
import { parseIP } from './ip.ts';
import {
  fetchCappedJSON,
  ResponseTooLargeError,
  WELL_KNOWN_MAX_BYTES,
  FOLLOWING_MAX_BYTES,
  type CappedJSONResult,
} from './capped_fetch.ts';

import * as ed25519 from 'npm:@noble/ed25519@2.0.0';
import { sha512 } from 'npm:@noble/hashes@1.3.3/sha512';

// ============================================================================
// MODULE-LEVEL CONFIGURABLE LIMITS
// ============================================================================

let _sizeLimits: SizeLimits = DEFAULT_CONFIG.sizeLimits;
let _timeouts: Timeouts = DEFAULT_CONFIG.timeouts;

/** Set validation config. Call once at startup before handling requests. */
export function setValidationConfig(sizeLimits: SizeLimits, timeouts: Timeouts): void {
  _sizeLimits = sizeLimits;
  _timeouts = timeouts;
}

// Configure SHA-512 for Ed25519
ed25519.etc.sha512Sync = (...messages: Uint8Array[]) => {
  return sha512(ed25519.etc.concatBytes(...messages));
};

// ============================================================================
// URL NORMALIZATION
// ============================================================================

/** Normalize a URL to use .md extension instead of .html. */
export function normalizeUrlToMd(url: string): string {
  return normalizeUrl(url);
}

/**
 * Normalize a URL: replace backslashes with forward slashes (Windows path leak)
 * and normalize .html extension to .md.
 */
export function normalizeUrl(url: string): string {
  // Replace backslashes with forward slashes (Windows filepath.Join leak)
  let normalized = url.replace(/\\/g, '/');
  // Normalize .html extension to .md
  if (normalized.endsWith('.html')) {
    normalized = normalized.slice(0, -5) + '.md';
  }
  return normalized;
}

// ============================================================================
// URL VALIDATION
// ============================================================================

/** Validates that a string is a properly formatted HTTPS URL. */
export function isValidHttpsUrl(url: string): boolean {
  if (url.length > _sizeLimits.urlMaxLength) return false;
  // A raw control character is refused outright. No legitimate URL carries
  // one, and the WHATWG parser silently deletes tab, LF and CR, so the string
  // the DS stores and relays is not the URL a JavaScript reader resolves, and
  // checking the parsed URL would be checking a different string.
  if (/[\x00-\x1f\x7f]/.test(url)) return false;
  if (hasDotSegment(url)) return false;
  // The host is written plainly: after `//`, with no user name, and as the very
  // name it resolves to, in any case. A URL parser also accepts `https:host/x`,
  // `https://%61.com/`, `https://alice.com@other.com/` and Unicode that folds to
  // another name (`alice。com`), and a reader or a query that takes the host from
  // the text would read another one, or none.
  const authority = /^https:\/\/([^/?#\\]+)/i.exec(url)?.[1];
  if (authority === undefined || /[^\x21-\x7e]/.test(authority)) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' && authority.replace(/:\d*$/, '').toLowerCase() === parsed.hostname;
  } catch {
    return false;
  }
}

/**
 * Reports a '.' or '..' path segment anywhere after the scheme — in the path or
 * the query, raw or percent-encoded.
 *
 * Defence in depth at the operator's own ingestion layer: such a URL was stored
 * and relayed in stream events to the sites it targets, where a key built from
 * it could walk inside the receiving site. Sites refuse these themselves; the DS
 * refusing them too means it never relays one. It validates input and acts for
 * no user.
 *
 * Checked on the RAW string: `new URL()` resolves '..' away, so the parsed path
 * would look clean. The query is included because a key builder that searched
 * the whole string once found a comment segment there.
 *
 * The string is reduced to what the most permissive reader could make of it,
 * and then tested. Each step below is a reader that exists, and the steps are
 * applied together, over and over, until a pass leaves the string unchanged:
 * a reader can chain them, so one step can expose work for another. Folding
 * `％２ｅ` gives `%2e`, which must then be decoded; decoding `%2%09e` gives
 * `%2<TAB>e`, which stripping turns into `%2e`. The passes are bounded, and a
 * string still changing when the bound is hit is refused rather than passed,
 * since no legitimate URL needs that many layers.
 * - Percent-encoding is decoded: `%252e` is refused because a reader that
 *   decodes twice sees '.'. Decoding a URL that was not a traversal cannot
 *   make it one by accident; only a segment that decodes to '.' or '..' is
 *   refused, so a literal '%' elsewhere is unaffected.
 * - A backslash counts as '/': ingestion rewrites '\' to '/' after validating,
 *   and a site decoding the path sees %2f and %5c as separators, so `..\` and
 *   `..%2f` would otherwise pass here and be stored as `../`.
 * - NFKC folding: a fullwidth dot (U+FF0E), a dot leader (U+2024, U+2025) and a
 *   fullwidth solidus (U+FF0F) fold to '.', '..' and '/'. A Go consumer never
 *   folds, but a normalising reader would, and no legitimate segment consists
 *   only of such characters.
 * - ASCII tab, LF and CR are removed, as the WHATWG URL parser does, so
 *   `..<TAB>` is the '..' a JavaScript reader resolves. (isValidHttpsUrl
 *   refuses them raw anyway; this keeps a tag target, which need not be a URL,
 *   under the same rule.)
 */
export function hasDotSegment(url: string): boolean {
  const i = url.indexOf('://');
  let rest = i >= 0 ? url.slice(i + 3) : url;
  for (let n = 0; ; n++) {
    if (n === DOT_SEGMENT_MAX_PASSES) return true;
    const next = percentDecodeLenient(rest)
      .normalize('NFKC')
      .replace(/[\t\n\r]/g, '')
      .replace(/\\/g, '/');
    if (next === rest) break;
    rest = next;
  }
  return /\/\.{1,2}(?=\/|\?|#|&|$)/.test(rest);
}

/** Passes of decode, fold and strip before hasDotSegment gives up and refuses.
 * Each layer of percent-encoding costs one pass. */
const DOT_SEGMENT_MAX_PASSES = 16;

/** Decodes every run of %XX escapes it can; a run that is not valid UTF-8 is
 * decoded byte by byte where ASCII and otherwise left as written. */
function percentDecodeLenient(s: string): string {
  return s.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run.replace(/%([0-7][0-9a-f])/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
    }
  });
}

// ============================================================================
// VERSION HASH VALIDATION
// ============================================================================

/**
 * Parses a stream `since` cursor: absent or empty means "from the start" ("0");
 * otherwise it must be a non-negative integer (the cursor is an event id), given
 * as a string of digits or a JSON number. Returns the canonical digit string,
 * or null for anything else, which callers answer with 400. The storage layer
 * parseInt()s it into SQL, so a non-numeric value used to reach it as NaN.
 */
export function parseStreamSince(raw: unknown): string | null {
  if (raw === undefined || raw === null || raw === '') return '0';
  if (typeof raw === 'number') {
    return Number.isSafeInteger(raw) && raw >= 0 ? String(raw) : null;
  }
  if (typeof raw === 'string' && /^[0-9]+$/.test(raw)) {
    const n = Number(raw);
    return Number.isSafeInteger(n) ? String(n) : null;
  }
  return null;
}

/**
 * Validates that a version string is sha256:<64 LOWER-CASE hex chars>. Upper
 * case is refused: a row stored with it would never compare equal to the
 * lower-case hash a verifier recomputes. Held to the shared vectors
 * (contract-fixtures/attestation-predicate-vectors.json, version_hash).
 */
export function isValidVersionHash(version: string): boolean {
  return /^sha256:[a-f0-9]{64}$/.test(version);
}

// ============================================================================
// EMAIL VALIDATION
// ============================================================================

/**
 * requireDomain returns the lower-cased domain from a request body, or null
 * when it is not a plain domain name. ⛔ Every request that names a site goes
 * through it: the name becomes the host of a URL the DS fetches and a line in
 * the directory, so `alice.com@attacker.com` would read as alice.com and be
 * answered by attacker.com.
 */
export function requireDomain(input: unknown): string | null {
  const d = (input as { domain?: unknown } | null)?.domain;
  return typeof d === 'string' && isValidDomain(d) ? d.toLowerCase() : null;
}

/** What a request naming something else as its domain is told. */
export const DOMAIN_REQUIRED = 'domain is required, as a plain domain name such as alice.com';

/** Simple email format validation. */
export function isValidEmail(email: string): boolean {
  if (email.length > 254) return false;
  return /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$/.test(email);
}

/**
 * A plain domain name: dot-separated labels of 1-63 letters, digits and inner
 * hyphens, at least two of them, the last one alphabetic or an encoded
 * international one (`xn--p1ai`). So never an address, a port, a path or a
 * user name.
 */
export function isValidDomain(domain: string): boolean {
  if (domain.length > 253) return false;
  return /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{0,58}[a-z0-9])$/i.test(domain);
}

/** Validates an author identity — either an email address or a domain. */
export function isValidAuthor(author: string): boolean {
  return isValidEmail(author) || isValidDomain(author);
}

// ============================================================================
// TIMESTAMP VALIDATION
// ============================================================================

/** Validates ISO 8601 UTC timestamp (must end with Z). */
export function isValidTimestamp(timestamp: string): boolean {
  if (!timestamp.endsWith('Z')) return false;
  const date = new Date(timestamp);
  return !isNaN(date.getTime());
}

// ============================================================================
// DOMAIN EXTRACTION
// ============================================================================

/** Extract domain (hostname) from a URL. Returns null if invalid. */
export function extractDomain(url: string): string | null {
  try {
    // DNS hostnames are case-insensitive (RFC 1123), normalize to lowercase
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/** Normalize a domain by stripping the www. prefix. */
export function normalizeWww(domain: string): string {
  return domain.replace(/^www\./i, '');
}

// ============================================================================
// SSRF PROTECTION
// ============================================================================

/** Validate that a domain is safe for outbound requests (not internal infra). */
export function validateDomainSafety(domain: string): { safe: boolean; reason?: string } {
  const lower = domain.toLowerCase();

  // Reject cloud metadata endpoints. Checked before the generic IPv4-literal
  // rule below so 169.254.169.254 reports the precise "metadata" reason
  // (the link-local SSRF target) rather than the broad "IP literal" message.
  const metadataHosts = ['169.254.169.254', 'metadata.google.internal'];
  if (metadataHosts.includes(lower)) {
    return { safe: false, reason: 'Cloud metadata endpoints are not allowed' };
  }

  // Reject IPv4 address literals
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(lower)) {
    return { safe: false, reason: 'IP address literals are not allowed' };
  }

  // Reject IPv6 address literals
  if (lower.includes(':') || lower.startsWith('[')) {
    return { safe: false, reason: 'IPv6 address literals are not allowed' };
  }

  // Reject localhost
  if (lower === 'localhost' || lower === 'localhost.localdomain') {
    return { safe: false, reason: 'localhost is not allowed' };
  }

  // Reject reserved TLDs
  const reservedTLDs = ['.local', '.internal', '.localhost', '.test', '.example', '.invalid'];
  for (const tld of reservedTLDs) {
    if (lower === tld.slice(1) || lower.endsWith(tld)) {
      return { safe: false, reason: `Reserved TLD ${tld} is not allowed` };
    }
  }

  // The rules above name what they refuse; this refuses everything else that
  // is not a plain name, such as `alice.com@10.0.0.1` or `alice.com/path?`.
  if (!isValidDomain(lower)) {
    return { safe: false, reason: 'Not a plain domain name' };
  }

  return { safe: true };
}

// ============================================================================
// CLIENT IP EXTRACTION
// ============================================================================

/** Extract client IP from request headers for rate limiting.
 * Prefers Fly-Client-IP (set by Fly.io proxy, not spoofable by clients),
 * then falls back to the last (rightmost) X-Forwarded-For entry. */
export function getClientIP(req: Request): string {
  return visitorBehindCloudflare(req, peerIP(req));
}

/** Whoever handed us the request: the client Fly's proxy reports. */
function peerIP(req: Request): string {
  // Fly-Client-IP is set by Fly's proxy and cannot be spoofed by clients
  const flyIP = req.headers.get('fly-client-ip');
  if (flyIP) return flyIP.trim();
  const forwarded = req.headers.get('x-forwarded-for');
  if (forwarded) {
    const parts = forwarded.split(',');
    const last = parts[parts.length - 1].trim();
    if (last) return last;
  }
  const realIP = req.headers.get('x-real-ip');
  if (realIP) return realIP.trim();
  return 'unknown';
}

// polis.pub's deployment: ds.polis.pub is behind Cloudflare, and the DS runs on
// Fly. A DS deployed elsewhere is unaffected unless Cloudflare is its peer, since
// the header is believed only from a Cloudflare address (below).
//
// ds.polis.pub is behind Cloudflare, so the client Fly reports is a Cloudflare
// EDGE, and every per-IP limit treated everyone routed through one edge as one
// client. Cloudflare names the visitor in CF-Connecting-IP — which anyone who
// reaches the Fly app directly can also set, so it is believed ONLY when the
// peer is itself a Cloudflare address. Mirrors the hosted webapp's
// polis's webapp/internal/server/cloudflare.go.
//
// CLOUDFLARE_RANGES is Cloudflare's published list, from
// https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6
// (fetched 2026-09-27). ⚠️ Refresh it when Cloudflare announces a change. A
// range missing here only means requests through it are keyed on the edge
// again; it never lets a spoofed header through.
const CLOUDFLARE_RANGES: Array<[bigint, number, 4 | 6]> = [
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
  '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
  '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
  '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
  '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
  '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
].map((cidr) => {
  const [addr, bits] = cidr.split('/');
  const parsed = parseIP(addr);
  if (!parsed) throw new Error(`bad Cloudflare range ${cidr}`);
  return [parsed[0], Number(bits), parsed[1]] as [bigint, number, 4 | 6];
});

function isCloudflare(ip: [bigint, 4 | 6]): boolean {
  const width = ip[1] === 4 ? 32 : 128;
  return CLOUDFLARE_RANGES.some(([net, bits, family]) => {
    if (family !== ip[1]) return false;
    const shift = BigInt(width - bits);
    return (ip[0] >> shift) === (net >> shift);
  });
}

/**
 * The visitor's address when peer is a Cloudflare edge and the request carries
 * a valid CF-Connecting-IP; otherwise peer unchanged.
 */
function visitorBehindCloudflare(req: Request, peer: string): string {
  const p = parseIP(peer);
  if (!p || !isCloudflare(p)) return peer;
  const cf = req.headers.get('cf-connecting-ip');
  if (!cf || !parseIP(cf)) return peer;
  return cf.trim();
}

// ============================================================================
// WELL-KNOWN POLIS (with TTL cache)
// ============================================================================

export interface WellKnownPolis {
  publicKey: string;
  email?: string;
  authorName?: string;
}

const WELL_KNOWN_CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const MAX_WELL_KNOWN_CACHE_SIZE = 5000;

interface WellKnownCacheEntry {
  data: WellKnownPolis;
  expiresAt: number;
}

const _wellKnownCache = new Map<string, WellKnownCacheEntry>();
// Map iteration order is insertion order, so we track access by
// deleting and re-inserting on each access (LRU via Map order).
const _wellKnownInflight = new Map<string, Promise<WellKnownPolis>>();

// Cache stats counters for observability
let _cacheHits = 0;
let _cacheMisses = 0;

// Performance callback for slow operations
type PerfCallback = (label: string, durationMs: number, params?: Record<string, unknown>) => void;
let _perfCallback: PerfCallback | undefined;

/** Set a performance callback. Called when operations exceed thresholds.
 *  well-known fetch: >500ms, signature verification: >10ms. */
export function setPerfCallback(cb: PerfCallback): void {
  _perfCallback = cb;
}

// Structured log callback for core handlers (no direct access to server logAction)
type LogCallback = (source: string, action: string, params: Record<string, unknown>, status: string) => void;
let _logCallback: LogCallback | null = null;

/** Set a structured log callback. Wired at server startup to bridge core → server logging. */
export function setLogCallback(cb: LogCallback): void { _logCallback = cb; }

/** Get the current log callback (for use in core handlers). */
export function getLogCallback(): LogCallback | null { return _logCallback; }

/**
 * The one way this module reads a body from a tenant-controlled URL: a capped
 * GET (see capped_fetch.ts). An oversized response is logged with the domain
 * and rethrown, so each caller fails it exactly as it fails an unreachable site.
 */
async function fetchTenantJSON(url: string, maxBytes: number): Promise<CappedJSONResult> {
  try {
    return await fetchCappedJSON(url, { maxBytes, timeoutMs: _timeouts.wellknownFetchMs });
  } catch (err) {
    if (err instanceof ResponseTooLargeError && _logCallback) {
      let domain = '';
      try { domain = new URL(url).hostname; } catch { /* keep empty */ }
      _logCallback('security', 'outbound_response_too_large', {
        domain,
        url,
        max_bytes: err.maxBytes,
        observed_bytes: err.observedBytes,
        detected_via: err.via,
      }, 'error');
    }
    throw err;
  }
}

/** Fetch and parse .well-known/polis, returning public key and optional email.
 *  Results are cached per URL for 5 minutes to avoid redundant HTTP fetches
 *  (e.g., sync loops making multiple authenticated DS queries per cycle).
 *  Concurrent requests for the same URL are coalesced into a single fetch. */
export async function fetchWellKnownPolis(wellKnownUrl: string): Promise<WellKnownPolis> {
  const cached = _wellKnownCache.get(wellKnownUrl);
  if (cached && cached.expiresAt > Date.now()) {
    _cacheHits++;
    // Move to end of Map (most recently used) for LRU ordering
    _wellKnownCache.delete(wellKnownUrl);
    _wellKnownCache.set(wellKnownUrl, cached);
    return cached.data;
  }
  _cacheMisses++;

  // Coalesce concurrent requests: if a fetch is already in-flight for this
  // URL, piggyback on it instead of firing a duplicate request.
  const inflight = _wellKnownInflight.get(wellKnownUrl);
  if (inflight) {
    return inflight;
  }

  const promise = _fetchWellKnownPolis(wellKnownUrl);
  _wellKnownInflight.set(wellKnownUrl, promise);
  try {
    return await promise;
  } finally {
    _wellKnownInflight.delete(wellKnownUrl);
  }
}

/** The most characters of a site's own name the DS keeps. */
const MAX_AUTHOR_NAME = 200;

/** Postgres refuses a NUL, and stores half a surrogate pair as something else. */
function isStorableText(text: string): boolean {
  return !text.includes('\0') && text.isWellFormed();
}

/**
 * The name a site gives itself, as the directory shows it: bounded, since a name
 * is not a place for a page of text. One that can't be stored counts as none:
 * this file is also where the site's key is read, for every request it signs,
 * and a bad name is no reason to refuse those.
 */
function siteName(name: unknown): string | undefined {
  if (typeof name !== 'string' || !isStorableText(name)) return undefined;
  // The cut may fall inside a surrogate pair: its first half goes too.
  return name.trim().slice(0, MAX_AUTHOR_NAME).replace(/[\ud800-\udbff]$/, '') || undefined;
}

async function _fetchWellKnownPolis(wellKnownUrl: string): Promise<WellKnownPolis> {
  const fetchStart = performance.now();
  const res = await fetchTenantJSON(wellKnownUrl, WELL_KNOWN_MAX_BYTES);
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${res.statusText}`);
  }
  // deno-lint-ignore no-explicit-any
  const data = (res.data ?? {}) as any;
  const fetchMs = Math.round(performance.now() - fetchStart);
  if (_perfCallback && fetchMs > 500) {
    _perfCallback('well_known_fetch', fetchMs, { url: wellKnownUrl });
  }
  if (!data.public_key || typeof data.public_key !== 'string') {
    throw new Error('Missing or invalid public_key field in .well-known/polis');
  }
  if (data.public_key.length > PUBLIC_KEY_MAX_LENGTH) {
    throw new Error(`public_key in .well-known/polis exceeds ${PUBLIC_KEY_MAX_LENGTH} characters`);
  }
  if (!isStorableText(data.public_key)) {
    throw new Error('public_key in .well-known/polis holds a NUL or half a surrogate pair');
  }
  const result: WellKnownPolis = {
    publicKey: data.public_key,
    email: typeof data.email === 'string' && isValidEmail(data.email) ? data.email : undefined,
    authorName: siteName(data.author_name),
  };

  // Evict oldest entries if cache is at capacity (LRU: first key = oldest)
  while (_wellKnownCache.size >= MAX_WELL_KNOWN_CACHE_SIZE) {
    const oldest = _wellKnownCache.keys().next().value;
    if (oldest !== undefined) _wellKnownCache.delete(oldest);
    else break;
  }

  _wellKnownCache.set(wellKnownUrl, {
    data: result,
    expiresAt: Date.now() + WELL_KNOWN_CACHE_TTL_MS,
  });

  return result;
}

/** Evict a single domain from the cache (e.g., after key rotation). */
export function evictWellKnownCache(wellKnownUrl: string): void {
  _wellKnownCache.delete(wellKnownUrl);
}

/** Clear the entire well-known cache. Useful for testing. */
export function clearWellKnownCache(): void {
  _wellKnownCache.clear();
}

/** Get cache hit/miss stats for observability. */
export function getWellKnownCacheStats(): { hits: number; misses: number; size: number; hit_rate: number } {
  const total = _cacheHits + _cacheMisses;
  return {
    hits: _cacheHits,
    misses: _cacheMisses,
    size: _wellKnownCache.size,
    hit_rate: total > 0 ? _cacheHits / total : 0,
  };
}

/** Reset cache stats counters. */
export function resetWellKnownCacheStats(): void {
  _cacheHits = 0;
  _cacheMisses = 0;
}

/**
 * What a caller is told when a site's key could not be read. ⛔ Never the reason:
 * the failure describes whatever answered at that address, and the caller chose
 * the address. The reason goes to the log (`public_key_fetch_failed`).
 */
export const KEY_FETCH_HINT = 'Check that the site is online over https and that /.well-known/polis has a public_key.';

/** Fetch public key from .well-known/polis. Thin wrapper for backwards compat. */
export async function fetchPublicKey(wellKnownUrl: string): Promise<string> {
  const wkp = await fetchWellKnownPolis(wellKnownUrl);
  return wkp.publicKey;
}

// ============================================================================
// FOLLOWING CHECK (network fetch, no DB)
// ============================================================================

/**
 * Check if a comment author's domain is in the post author's following list.
 * Gracefully returns false on any error.
 */
export async function isAuthorFollowed(
  postAuthorDomain: string,
  commentAuthorDomain: string,
): Promise<boolean> {
  try {
    const followingUrl = `https://${postAuthorDomain}/content/pub.polis.core/follow/following.json`;
    const res = await fetchTenantJSON(followingUrl, FOLLOWING_MAX_BYTES);
    if (!res.ok) return false;

    // deno-lint-ignore no-explicit-any
    const data = (res.data ?? {}) as any;
    if (!data.following || !Array.isArray(data.following)) return false;

    for (const entry of data.following) {
      if (!entry.url || typeof entry.url !== 'string') continue;
      const followedDomain = extractDomain(entry.url);
      if (
        followedDomain &&
        normalizeWww(followedDomain.toLowerCase()) ===
          normalizeWww(commentAuthorDomain.toLowerCase())
      ) {
        return true;
      }
    }
    return false;
  } catch {
    return false;
  }
}

// The DS's fetch of a tenant's published `rules.jsonl`
// (`fetchPolicies`, with its cache and its `ds-default` fallback) was DELETED
// here: it had no callers left once the DS stopped deciding blessings for a
// user, and its fallback branches were the only writers of
// `policy_source: "ds-default"` and `fallback_reason`. ⛔ Do not reintroduce a
// policy fetch on this side — a tenant's rules are applied by the tenant's own
// site. `getDSDefaultPolicies` is untouched and still seeds Layer 3 operator
// ingestion at boot (`server/src/index.ts`).

// ============================================================================
// ED25519 SIGNATURE VERIFICATION
// ============================================================================

/** Helper to write a length-prefixed string/bytes for SSH format. */
function writeString(data: Uint8Array): Uint8Array {
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, data.length, false);
  return new Uint8Array([...length, ...data]);
}

/** Parse OpenSSH Ed25519 signature format to extract raw 64-byte signature. */
function parseOpenSSHSignature(opensshSig: string): Uint8Array {
  const base64Sig = opensshSig
    .replace(/-----BEGIN SSH SIGNATURE-----/, '')
    .replace(/-----END SSH SIGNATURE-----/, '')
    .replace(/\s/g, '');

  const binaryData = Uint8Array.from(atob(base64Sig), (c) => c.charCodeAt(0));

  const readUint32 = (offset: number): number => {
    return (
      (binaryData[offset] << 24) |
      (binaryData[offset + 1] << 16) |
      (binaryData[offset + 2] << 8) |
      binaryData[offset + 3]
    );
  };

  const readString = (offset: number): [string, number] => {
    const length = readUint32(offset);
    const str = new TextDecoder().decode(
      binaryData.slice(offset + 4, offset + 4 + length),
    );
    return [str, offset + 4 + length];
  };

  let offset = 0;

  const magic = new TextDecoder().decode(binaryData.slice(0, 6));
  if (magic !== 'SSHSIG') {
    throw new Error('Invalid SSH signature: missing magic bytes');
  }
  offset += 6;

  const version = readUint32(offset);
  offset += 4;
  if (version !== 1) {
    throw new Error(`Unsupported SSH signature version: ${version}`);
  }

  // Skip public key type, namespace, reserved, hash algorithm
  const [_pubkeyType, o1] = readString(offset);
  const [_namespace, o2] = readString(o1);
  const [_reserved, o3] = readString(o2);
  const [_hashAlgo, o4] = readString(o3);
  offset = o4;

  // Read signature blob
  const _sigLength = readUint32(offset);
  offset += 4;

  const [_sigAlgo, o5] = readString(offset);
  offset = o5;

  const ed25519SigLength = readUint32(offset);
  offset += 4;

  if (ed25519SigLength !== 64) {
    throw new Error(
      `Invalid Ed25519 signature length: ${ed25519SigLength} (expected 64)`,
    );
  }

  return binaryData.slice(offset, offset + 64);
}

/** The most characters a public key may have, its comment included. */
const PUBLIC_KEY_MAX_LENGTH = 512;

/** Whether a value is an OpenSSH Ed25519 public key, with or without a comment. */
export function isPublicKey(key: unknown): key is string {
  if (typeof key !== 'string' || key.length > PUBLIC_KEY_MAX_LENGTH) return false;
  try {
    return parseOpenSSHPublicKey(key).length === 32;
  } catch {
    return false;
  }
}

/**
 * The raw 32-byte Ed25519 key, base64, of a key given as `ssh-ed25519 …` (any
 * comment ignored) or as raw base64. Throws on anything else. Two keys are the
 * same key exactly when these strings are equal.
 */
export function rawEd25519PublicKeyBase64(key: string): string {
  const k = key.trim();
  if (k.startsWith('ssh-ed25519 ')) {
    return btoa(String.fromCharCode(...parseOpenSSHPublicKey(k)));
  }
  const raw = Uint8Array.from(atob(k), (c) => c.charCodeAt(0));
  if (raw.length !== 32) throw new Error(`Invalid Ed25519 public key length: ${raw.length}`);
  return btoa(String.fromCharCode(...raw));
}

/** Parse OpenSSH public key format to extract raw 32-byte Ed25519 key. */
function parseOpenSSHPublicKey(opensshPubkey: string): Uint8Array {
  const parts = opensshPubkey.trim().split(/\s+/);
  if (parts[0] !== 'ssh-ed25519') {
    throw new Error('Invalid public key type. Expected ssh-ed25519');
  }

  const pubkeyBlob = Uint8Array.from(atob(parts[1]), (c) => c.charCodeAt(0));

  let offset = 0;
  const keyTypeLength =
    (pubkeyBlob[offset] << 24) |
    (pubkeyBlob[offset + 1] << 16) |
    (pubkeyBlob[offset + 2] << 8) |
    pubkeyBlob[offset + 3];
  offset += 4 + keyTypeLength;

  const pubkeyLength =
    (pubkeyBlob[offset] << 24) |
    (pubkeyBlob[offset + 1] << 16) |
    (pubkeyBlob[offset + 2] << 8) |
    pubkeyBlob[offset + 3];
  offset += 4;

  if (pubkeyLength !== 32) {
    throw new Error(`Invalid Ed25519 public key length: ${pubkeyLength}`);
  }

  return pubkeyBlob.slice(offset, offset + 32);
}

/**
 * The SSHSIG namespace every existing polis signature was made under. ⛔ It never
 * changes for an existing format: none of those signatures could be re-made. A
 * NEW signed format takes its own namespace (see ds_key_history.ts), so a
 * signature over one format can never be presented as another.
 */
export const SSH_NAMESPACE_FILE = 'file';

/**
 * Verify Ed25519 signature in OpenSSH format.
 * Constructs the SSH signing blob (SSHSIG + namespace + hash) before verifying.
 */
export async function verifyEd25519Signature(
  message: string,
  opensshSignature: string,
  opensshPublicKey: string,
  sshNamespace = SSH_NAMESPACE_FILE,
): Promise<boolean> {
  const verifyStart = performance.now();
  try {
    const signatureBytes = parseOpenSSHSignature(opensshSignature);
    const publicKeyBytes = parseOpenSSHPublicKey(opensshPublicKey);

    const MAGIC_PREAMBLE = new TextEncoder().encode('SSHSIG');
    const namespace = writeString(new TextEncoder().encode(sshNamespace));
    const reserved = writeString(new Uint8Array(0));
    const hashAlgorithm = writeString(new TextEncoder().encode('sha512'));
    const messageHash = sha512(new TextEncoder().encode(message));
    const hashValue = writeString(messageHash);

    const signingBlob = new Uint8Array([
      ...MAGIC_PREAMBLE,
      ...namespace,
      ...reserved,
      ...hashAlgorithm,
      ...hashValue,
    ]);

    const result = await ed25519.verify(signatureBytes, signingBlob, publicKeyBytes);
    const verifyMs = Math.round(performance.now() - verifyStart);
    if (_perfCallback && verifyMs > 10) {
      _perfCallback('signature_verify', verifyMs);
    }
    return result;
  } catch {
    return false;
  }
}

// ============================================================================
// SERVICE ATTESTATION (SIGNING)
// ============================================================================

/**
 * Create a service attestation by signing with the DS private key.
 * Returns an OpenSSH format signature.
 */
export async function createServiceAttestation(
  message: string,
  privateKeyBase64: string,
  sshNamespace = SSH_NAMESPACE_FILE,
): Promise<string> {
  const privateKeyBytes = Uint8Array.from(
    atob(privateKeyBase64),
    (c) => c.charCodeAt(0),
  );
  if (privateKeyBytes.length !== 32) {
    throw new Error(
      `Invalid private key length: ${privateKeyBytes.length} (expected 32)`,
    );
  }

  const MAGIC_PREAMBLE = new TextEncoder().encode('SSHSIG');
  const namespace = writeString(new TextEncoder().encode(sshNamespace));
  const reserved = writeString(new Uint8Array(0));
  const hashAlgorithm = writeString(new TextEncoder().encode('sha512'));
  const messageHash = sha512(new TextEncoder().encode(message));
  const hashValue = writeString(messageHash);

  const signingBlob = new Uint8Array([
    ...MAGIC_PREAMBLE,
    ...namespace,
    ...reserved,
    ...hashAlgorithm,
    ...hashValue,
  ]);

  const signature = await ed25519.sign(signingBlob, privateKeyBytes);
  return buildOpenSSHSignature(signature, privateKeyBytes, sshNamespace);
}

/**
 * The public key (raw 32 bytes, base64) of a DS private key in the form
 * createServiceAttestation takes. Used to check that the key the DS signs with
 * is the key its own published history names as current.
 */
export async function publicKeyBase64FromPrivate(privateKeyBase64: string): Promise<string> {
  const privateKeyBytes = Uint8Array.from(atob(privateKeyBase64), (c) => c.charCodeAt(0));
  if (privateKeyBytes.length !== 32) {
    throw new Error(`Invalid private key length: ${privateKeyBytes.length} (expected 32)`);
  }
  const pub = await ed25519.getPublicKeyAsync(privateKeyBytes);
  return btoa(String.fromCharCode(...pub));
}

/** Build an OpenSSH format signature from raw Ed25519 signature bytes. */
function buildOpenSSHSignature(
  rawSignature: Uint8Array,
  privateKey: Uint8Array,
  sshNamespace: string,
): string {
  const publicKey = ed25519.getPublicKey(privateKey);

  const lengthPrefix = (data: Uint8Array): Uint8Array => {
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, data.length, false);
    return new Uint8Array([...len, ...data]);
  };

  const keyType = new TextEncoder().encode('ssh-ed25519');
  const pubkeyBlob = new Uint8Array([
    ...lengthPrefix(keyType),
    ...lengthPrefix(publicKey),
  ]);

  const sigAlgo = new TextEncoder().encode('ssh-ed25519');
  const sigBlob = new Uint8Array([
    ...lengthPrefix(sigAlgo),
    ...lengthPrefix(rawSignature),
  ]);

  const magic = new TextEncoder().encode('SSHSIG');
  const version = new Uint8Array(4);
  new DataView(version.buffer).setUint32(0, 1, false);

  const ns = new TextEncoder().encode(sshNamespace);
  const hashAlgo = new TextEncoder().encode('sha512');

  const fullSig = new Uint8Array([
    ...magic,
    ...version,
    ...lengthPrefix(pubkeyBlob),
    ...lengthPrefix(ns),
    ...lengthPrefix(new Uint8Array(0)),
    ...lengthPrefix(hashAlgo),
    ...lengthPrefix(sigBlob),
  ]);

  const base64Sig = btoa(String.fromCharCode(...fullSig));
  const lines = [];
  for (let i = 0; i < base64Sig.length; i += 70) {
    lines.push(base64Sig.slice(i, i + 70));
  }

  return [
    '-----BEGIN SSH SIGNATURE-----',
    ...lines,
    '-----END SSH SIGNATURE-----',
  ].join('\n');
}

// ============================================================================
// CANONICAL JSON BUILDERS
// ============================================================================

/**
 * Build canonical JSON for site registration signature verification.
 *
 * `timestamp` is when the request was signed. An `unregister` always carries
 * one. A `register` without one is the older form, whose signature never stops
 * verifying: registerSite accepts it only for a domain this DS has never
 * registered. Freshness is checked separately (validateSignedRequestTimestamp).
 *
 * ⛔ The DS's own countersignature on a registration covers the form WITHOUT a
 * timestamp, whichever form the site sent: every verifier already shipped
 * rebuilds exactly those bytes.
 */
export function buildSiteCanonicalJSON(
  version: number,
  action: string,
  domain: string,
  timestamp = '',
): string {
  if (timestamp === '') {
    return JSON.stringify({ version, action, domain });
  }
  return JSON.stringify({ version, action, domain, timestamp });
}

/** Build canonical JSON for content registration signature verification. */
export function buildContentCanonicalJSON(
  type: string,
  url: string,
  version: string,
  author: string,
  metadata: Record<string, unknown>,
): string {
  return JSON.stringify({ type, url, version, author, metadata });
}

/**
 * Build canonical JSON for content unregistration signature verification.
 *
 * Since 2026-05-18: timestamp required. Pre-fix canonical was
 * `{type, url}` with no freshness — DS exposed signatures in
 * unauthenticated query responses, so attackers scraped signed
 * unpublish events and replayed them after republish to delete URLs
 * a second time. Server-side freshness validated separately via
 * validateSignedRequestTimestamp.
 */
export function buildContentUnregisterCanonicalJSON(
  type: string,
  url: string,
  timestamp: string,
  marker?: AgentMarker,
): string {
  // A user agent's marker is appended, agent then grant, only when present
  // (delegation.md §7), so an unmarked request's bytes never moved. Pinned by
  // contract-fixtures/content-marker-signature.json.
  return JSON.stringify({ type, url, timestamp, ...(marker && { agent: marker.agent, grant: marker.grant }) });
}

/**
 * The canonical object a content registration signs: the type's own fields
 * (its validator's buildCanonicalPayload), then a user agent's marker, agent
 * then grant, only when present (delegation.md §7).
 *
 * With a `timestamp` it is the current form: `action` first, so the bytes say
 * what they ask for, and the time the request was signed after the type's own
 * fields. Without one it is the older form, whose bytes are exactly what they
 * always were. Both are pinned by contract-fixtures/registration-signature.json.
 */
export function contentRegisterCanonical(
  base: Record<string, unknown>,
  marker?: AgentMarker | null,
  timestamp?: string,
): Record<string, unknown> {
  return {
    ...(timestamp && { action: 'content-register' }),
    ...base,
    ...(timestamp && { timestamp }),
    ...(marker && { agent: marker.agent, grant: marker.grant }),
  };
}

/**
 * Whether two armoured signatures are the same signature. Verification reads
 * only the 64 signature bytes, so the same signature can be re-wrapped into any
 * number of texts that verify; comparing the texts would miss a replay.
 */
export function sameSignature(a: string, b: string): boolean {
  if (a === b) return true;
  try {
    const x = parseOpenSSHSignature(a);
    const y = parseOpenSSHSignature(b);
    return x.length === y.length && x.every((v, i) => v === y[i]);
  } catch {
    return false;
  }
}

/**
 * Build canonical JSON for relationship update signature verification.
 *
 * Since 2026-05-18: timestamp required. Pre-fix canonical was
 * `{type, source_url, target_url, action}` — captured grant
 * signatures could be replayed after a later deny to revert the
 * decision back to granted. Server-side freshness validated
 * separately via validateSignedRequestTimestamp.
 *
 * A user agent's act carries a MARKER — `agent` and
 * `grant` — appended after the five fields, in that order, and only when
 * present (delegation.md §5.1). ⛔ An unmarked request's bytes are exactly the
 * five-field form, so every signature made before the marker, and every
 * decision a user makes by hand, still verifies. The order is the Go client's
 * struct order; pinned by contract-fixtures/relationship-signature.json.
 */
export function buildRelationshipCanonicalJSON(
  type: string,
  sourceUrl: string,
  targetUrl: string,
  action: string,
  timestamp: string,
  marker?: AgentMarker,
): string {
  return JSON.stringify({
    type,
    source_url: sourceUrl,
    target_url: targetUrl,
    action,
    timestamp,
    ...(marker && { agent: marker.agent, grant: marker.grant }),
  });
}

/** A user agent's marker on a signed request: its name and the grant it acted under. */
export interface AgentMarker {
  agent: string;
  grant: string;
}

/**
 * The marker a relationship request carries, or null for none.
 *
 * ⚠️ A HALF MARKER IS MALFORMED, not a finding about a grant: it is refused
 * with the other payload errors (the Go client refuses to send one). Returns
 * the error string in that case.
 */
export function relationshipMarker(p: Record<string, unknown>): AgentMarker | null | string {
  const hasAgent = p.agent !== undefined && p.agent !== null && p.agent !== '';
  const hasGrant = p.grant !== undefined && p.grant !== null && p.grant !== '';
  if (!hasAgent && !hasGrant) return null;
  if (!hasAgent || !hasGrant) return 'an agent marker needs both agent and grant';
  // The user's name for the agent (https://github.com/polis-sites/polis/blob/main/docs/signet/spec/delegation.md §3), as the Go client writes
  // it into a post's or comment's frontmatter: a letter or digit first, then
  // letters, digits, spaces, '.', '_' or '-', at most 64, untrimmed space
  // refused. ("Claude Code" is one a user gave a connection; "rosie" is polis's own agent.)
  if (
    typeof p.agent !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/.test(p.agent) ||
    p.agent.trim() !== p.agent || !/[A-Za-z]/.test(p.agent)
  ) {
    return 'agent must be a short name: letters, digits, spaces, . _ or -';
  }
  if (typeof p.grant !== 'string' || !isValidHttpsUrl(p.grant)) {
    return 'grant must be a valid HTTPS URL';
  }
  return { agent: p.agent, grant: p.grant };
}

/** agentMarker is relationshipMarker for any signed request that may carry a marker. */
export const agentMarker = relationshipMarker;

/**
 * Shared timestamp-freshness validator for signed request payloads.
 *
 * Replay-safety helper (2026-05-18) used by the
 * three canonical builders above. Returns null on success, or an
 * error string identifying the validation failure. Window is ±5
 * minutes; matches the existing query-auth freshness check
 * (_timeouts.getAuthMaxAgeMs in validation.ts:831).
 *
 * Accepts ISO 8601 timestamps. Rejects empty string, malformed
 * dates, and timestamps further than 5 minutes from server clock
 * (in either direction — past or future, since client clocks may
 * skew either way).
 */
export function validateSignedRequestTimestamp(timestamp: string): string | null {
  if (!timestamp || typeof timestamp !== 'string') {
    return 'timestamp is required';
  }
  const tsDate = new Date(timestamp);
  if (isNaN(tsDate.getTime())) {
    return 'timestamp must be a valid ISO 8601 timestamp';
  }
  const age = Math.abs(Date.now() - tsDate.getTime());
  if (age > _timeouts.getAuthMaxAgeMs) {
    const maxMinutes = Math.round(_timeouts.getAuthMaxAgeMs / 60000);
    return `timestamp is too old or too far in the future (max ${maxMinutes} minutes)`;
  }
  return null;
}

/** Build canonical JSON for stream publish signature verification. */
export function buildStreamCanonicalJSON(
  type: string,
  payload: Record<string, unknown>,
): string {
  return JSON.stringify({ type, payload });
}

/** Build canonical JSON for GET request authentication. */
export function buildQueryAuthCanonicalJSON(
  domain: string,
  timestamp: string,
): string {
  return JSON.stringify({ action: 'query', domain, timestamp });
}

// ============================================================================
// SIGNED GET REQUEST AUTHENTICATION
// ============================================================================

// GET_AUTH_MAX_AGE_MS is now configurable via _timeouts.getAuthMaxAgeMs

export interface GetAuthResult {
  authenticated: boolean;
  domain: string | null;
}

/**
 * Authenticate an optional signed GET request.
 *
 * Returns GetAuthResult on success/no-auth, or an object with `error`
 * fields on auth failure (caller decides how to format the HTTP response).
 */
export async function authenticateGetRequest(
  headers: {
    domain: string | null;
    signature: string | null;
    timestamp: string | null;
  },
): Promise<GetAuthResult | { error: string; code: string }> {
  const { domain, signature, timestamp } = headers;

  // No auth headers = unauthenticated (not an error)
  if (!domain && !signature && !timestamp) {
    return { authenticated: false, domain: null };
  }

  // Partially present = error
  if (!domain || !signature || !timestamp) {
    return {
      error:
        'Incomplete auth headers. All three required: X-Polis-Domain, X-Polis-Signature, X-Polis-Timestamp',
      code: 'AUTH_INCOMPLETE',
    };
  }

  // Validate timestamp freshness
  const tsDate = new Date(timestamp);
  if (isNaN(tsDate.getTime())) {
    return {
      error: 'X-Polis-Timestamp must be a valid ISO 8601 timestamp',
      code: 'AUTH_INVALID_TIMESTAMP',
    };
  }

  const age = Math.abs(Date.now() - tsDate.getTime());
  if (age > _timeouts.getAuthMaxAgeMs) {
    const maxMinutes = Math.round(_timeouts.getAuthMaxAgeMs / 60000);
    return {
      error:
        `X-Polis-Timestamp is too old or too far in the future (max ${maxMinutes} minutes)`,
      code: 'AUTH_TIMESTAMP_EXPIRED',
    };
  }

  // Validate domain safety before making outbound request
  const domainSafety = validateDomainSafety(domain);
  if (!domainSafety.safe) {
    return { error: `Invalid domain: ${domainSafety.reason}`, code: 'AUTH_INVALID_DOMAIN' };
  }

  // Build canonical payload and verify
  const canonicalPayload = buildQueryAuthCanonicalJSON(domain, timestamp);

  try {
    const wellKnownUrl = `https://${domain}/.well-known/polis`;
    const publicKey = await fetchPublicKey(wellKnownUrl);
    const valid = await verifyEd25519Signature(
      canonicalPayload,
      signature,
      publicKey,
    );
    if (!valid) {
      return { error: 'Signature verification failed', code: 'AUTH_SIGNATURE_INVALID' };
    }
    return { authenticated: true, domain: domain.toLowerCase() };
  } catch {
    return {
      error: 'Failed to verify domain ownership',
      code: 'AUTH_VERIFICATION_FAILED',
    };
  }
}

// ============================================================================
// OPERATOR AUTHENTICATION
// ============================================================================

/**
 * Validate operator API key from Authorization header.
 * Platform-agnostic: takes the header value and key, not a Request object.
 */
export function validateOperatorAuth(
  authorizationHeader: string | null,
  operatorApiKeys: string[] | string | undefined,
): { valid: boolean; keyIndex?: number } {
  if (!authorizationHeader || !authorizationHeader.startsWith('Bearer ')) {
    return { valid: false };
  }
  const token = authorizationHeader.slice(7);

  // Normalize to array of keys
  let keys: string[];
  if (Array.isArray(operatorApiKeys)) {
    keys = operatorApiKeys;
  } else if (typeof operatorApiKeys === 'string' && operatorApiKeys.length > 0) {
    keys = operatorApiKeys.split(',').map(k => k.trim()).filter(Boolean);
  } else {
    console.error('OPERATOR_API_KEY(S) not configured');
    return { valid: false };
  }

  if (keys.length === 0) {
    console.error('OPERATOR_API_KEY(S) not configured');
    return { valid: false };
  }

  // Check against all keys using timing-safe comparison
  for (let i = 0; i < keys.length; i++) {
    if (timingSafeEqual(token, keys[i])) {
      return { valid: true, keyIndex: i };
    }
  }
  return { valid: false };
}

/**
 * Constant-time string comparison to prevent timing attacks.
 *
 * Both inputs are hashed to fixed-length SHA-512 digests first, so the loop
 * always runs over 64 bytes. Comparing the raw bytes returned early on a
 * length mismatch, which leaked the configured key's length through timing.
 */
export function timingSafeEqual(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  const digA = sha512(encoder.encode(a));
  const digB = sha512(encoder.encode(b));
  let result = 0;
  for (let i = 0; i < digA.length; i++) {
    result |= digA[i] ^ digB[i];
  }
  return result === 0;
}

// ============================================================================
// PLUGGABLE CONTENT TYPE VALIDATOR REGISTRY
// ============================================================================

export interface ContentTypeValidator {
  type: string;
  validateRegister(payload: ContentRegisterPayload): ValidationResult;
  extractActor(payload: ContentRegisterPayload): string;
  buildCanonicalPayload(
    payload: ContentRegisterPayload,
  ): Record<string, unknown>;
}

export interface RelationshipTypeValidator {
  type: string;
  validateCreate(payload: unknown): ValidationResult;
  validateUpdate(
    payload: RelationshipUpdatePayload,
    existing: unknown,
  ): ValidationResult;
}

const contentValidators = new Map<string, ContentTypeValidator>();
const relationshipValidators = new Map<string, RelationshipTypeValidator>();

export function registerContentValidator(
  validator: ContentTypeValidator,
): void {
  contentValidators.set(validator.type, validator);
}

export function registerRelationshipValidator(
  validator: RelationshipTypeValidator,
): void {
  relationshipValidators.set(validator.type, validator);
}

export function getContentValidator(
  type: string,
): ContentTypeValidator | undefined {
  return contentValidators.get(type);
}

export function getRelationshipValidator(
  type: string,
): RelationshipTypeValidator | undefined {
  return relationshipValidators.get(type);
}

// ============================================================================
// BUILT-IN VALIDATORS: polis.post
// ============================================================================

const polisPostValidator: ContentTypeValidator = {
  type: 'pub.polis.post',

  validateRegister(payload: ContentRegisterPayload): ValidationResult {
    const meta = payload.metadata;
    if (!meta) {
      return { valid: false, error: 'metadata is required for polis.post' };
    }
    if (
      typeof meta.title !== 'string' ||
      (meta.title as string).length === 0
    ) {
      return {
        valid: false,
        error: 'metadata.title must be a non-empty string',
      };
    }
    if (
      typeof meta.published_at !== 'string' ||
      !isValidTimestamp(meta.published_at as string)
    ) {
      return {
        valid: false,
        error: 'metadata.published_at must be a valid ISO 8601 timestamp',
      };
    }
    if (
      typeof meta.last_updated_at !== 'string' ||
      !isValidTimestamp(meta.last_updated_at as string)
    ) {
      return {
        valid: false,
        error: 'metadata.last_updated_at must be a valid ISO 8601 timestamp',
      };
    }
    return { valid: true };
  },

  extractActor(payload: ContentRegisterPayload): string {
    return extractDomain(payload.url) || '';
  },

  buildCanonicalPayload(
    payload: ContentRegisterPayload,
  ): Record<string, unknown> {
    return {
      type: payload.type,
      url: payload.url,
      version: payload.version,
      author: payload.author,
      metadata: payload.metadata,
    };
  },
};

// ============================================================================
// BUILT-IN VALIDATORS: polis.comment
// ============================================================================

const polisCommentValidator: ContentTypeValidator = {
  type: 'pub.polis.comment',

  validateRegister(payload: ContentRegisterPayload): ValidationResult {
    const meta = payload.metadata;
    if (!meta) {
      return { valid: false, error: 'metadata is required for polis.comment' };
    }
    if (
      typeof meta.in_reply_to !== 'string' ||
      !isValidHttpsUrl(meta.in_reply_to as string)
    ) {
      return {
        valid: false,
        error: 'metadata.in_reply_to must be a valid HTTPS URL',
      };
    }
    if (
      typeof meta.root_post !== 'string' ||
      !isValidHttpsUrl(meta.root_post as string)
    ) {
      return {
        valid: false,
        error: 'metadata.root_post must be a valid HTTPS URL',
      };
    }
    if (
      meta.in_reply_to_version !== undefined &&
      meta.in_reply_to_version !== null
    ) {
      if (
        typeof meta.in_reply_to_version !== 'string' ||
        !isValidVersionHash(meta.in_reply_to_version as string)
      ) {
        return {
          valid: false,
          error:
            'metadata.in_reply_to_version must be a valid sha256 hash',
        };
      }
    }
    if (
      typeof meta.timestamp !== 'string' ||
      !isValidTimestamp(meta.timestamp as string)
    ) {
      return {
        valid: false,
        error: 'metadata.timestamp must be a valid ISO 8601 timestamp',
      };
    }
    return { valid: true };
  },

  extractActor(payload: ContentRegisterPayload): string {
    return extractDomain(payload.url) || '';
  },

  buildCanonicalPayload(
    payload: ContentRegisterPayload,
  ): Record<string, unknown> {
    return {
      type: payload.type,
      url: payload.url,
      version: payload.version,
      author: payload.author,
      metadata: payload.metadata,
    };
  },
};

// ============================================================================
// BUILT-IN VALIDATORS: polis.blessing (relationship)
// ============================================================================

const polisBlessingValidator: RelationshipTypeValidator = {
  type: 'pub.polis.comment.blessing',

  validateCreate(payload: unknown): ValidationResult {
    const p = payload as Record<string, unknown>;
    if (!p.source_url || !isValidHttpsUrl(p.source_url as string)) {
      return { valid: false, error: 'source_url must be a valid HTTPS URL' };
    }
    if (!p.target_url || !isValidHttpsUrl(p.target_url as string)) {
      return { valid: false, error: 'target_url must be a valid HTTPS URL' };
    }
    return { valid: true };
  },

  validateUpdate(
    payload: RelationshipUpdatePayload,
    _existing: unknown,
  ): ValidationResult {
    if (!['grant', 'deny'].includes(payload.action)) {
      return { valid: false, error: 'action must be "grant" or "deny"' };
    }
    if (!payload.source_url || !isValidHttpsUrl(payload.source_url)) {
      return { valid: false, error: 'source_url must be a valid HTTPS URL' };
    }
    if (!payload.target_url || !isValidHttpsUrl(payload.target_url)) {
      return { valid: false, error: 'target_url must be a valid HTTPS URL' };
    }
    if (!payload.signature || payload.signature.length === 0) {
      return { valid: false, error: 'signature must be a non-empty string' };
    }
    return { valid: true };
  },
};

// ============================================================================
// BUILT-IN VALIDATORS: polis.tag
// ============================================================================

const polisTagValidator: ContentTypeValidator = {
  type: 'pub.polis.tag',

  validateRegister(payload: ContentRegisterPayload): ValidationResult {
    const meta = payload.metadata;
    if (!meta) {
      return { valid: false, error: 'metadata is required for polis.tag' };
    }
    if (typeof meta.tag !== 'string' || (meta.tag as string).length === 0) {
      return {
        valid: false,
        error: 'metadata.tag must be a non-empty string',
      };
    }
    if (
      typeof meta.target !== 'string' ||
      (meta.target as string).length === 0
    ) {
      return {
        valid: false,
        error: 'metadata.target must be a non-empty string',
      };
    }
    // The target is stored and relayed in tag.applied/tag.removed. It is
    // usually a URL but is not required to be one, so only the dot-segment
    // rule applies; the leading '/' makes a relative '../x' count too.
    if (hasDotSegment('/' + (meta.target as string))) {
      return {
        valid: false,
        error: 'metadata.target must not contain a dot segment',
      };
    }
    return { valid: true };
  },

  extractActor(payload: ContentRegisterPayload): string {
    return extractDomain(payload.url) || '';
  },

  buildCanonicalPayload(
    payload: ContentRegisterPayload,
  ): Record<string, unknown> {
    return {
      type: payload.type,
      url: payload.url,
      version: payload.version,
      author: payload.author,
      metadata: payload.metadata,
    };
  },
};

// ============================================================================
// BUILT-IN VALIDATORS: polis.attestation
// ============================================================================

/**
 * pub.polis.attestation — a signed claim one party makes about someone or
 * something else.
 *
 * The DS row exists so `version` has a reader: it is the sha256 of the record's
 * canonical signing bytes, and it is how the DS tells a changed row from an
 * unchanged one. Everything else here is addressing.
 *
 * ⚠️ THE PREDICATE IS NOT VALIDATED AGAINST A LIST, AND MUST NOT BE. A reader
 * that rejects a predicate it does not recognise means no predicate can ever be
 * added without breaking every deployed reader, and third parties can never
 * build on the format. The DS checks that a predicate is PRESENT and
 * fully-qualified — enough to keep junk off the network — and says nothing
 * about what it means. Same rule for subject_type: it must be there, it is not
 * checked against a set.
 *
 * The precedent is deliberate: IETF AIPREF (draft-ietf-aipref-vocab-06 §6.4)
 * requires unknown labels to be IGNORED rather than treated as failure.
 */
const polisAttestationValidator: ContentTypeValidator = {
  type: 'pub.polis.attestation',

  validateRegister(payload: ContentRegisterPayload): ValidationResult {
    const meta = payload.metadata;
    if (!meta) {
      return { valid: false, error: 'metadata is required for polis.attestation' };
    }

    const predicate = meta.predicate;
    if (typeof predicate !== 'string' || predicate.length === 0) {
      return {
        valid: false,
        error: 'metadata.predicate must be a non-empty string',
      };
    }
    // Fully qualified, always, in the wire format — the namespace is what lets
    // a reader see WHOSE predicate it is without recognising it. The short form
    // ("same-as") is for prose only.
    if (!/^[a-z0-9][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+$/.test(predicate)) {
      return {
        valid: false,
        error:
          'metadata.predicate must be fully qualified, e.g. "pub.polis.attestation.same-as"',
      };
    }

    if (typeof meta.subject !== 'string' || (meta.subject as string).length === 0) {
      return {
        valid: false,
        error: 'metadata.subject must be a non-empty string',
      };
    }
    if (
      typeof meta.subject_type !== 'string' ||
      (meta.subject_type as string).length === 0
    ) {
      return {
        valid: false,
        error: 'metadata.subject_type must be a non-empty string',
      };
    }

    // A pin, when present, names exact bytes. An unpinned claim omits the key
    // entirely rather than sending it empty — an empty string would be a
    // different byte sequence on each side of the signature.
    if ('subject_version' in meta) {
      if (
        typeof meta.subject_version !== 'string' ||
        !/^sha256:[0-9a-f]{64}$/.test(meta.subject_version as string)
      ) {
        return {
          valid: false,
          error:
            'metadata.subject_version must be "sha256:" followed by 64 hex characters',
        };
      }
    }

    return { valid: true };
  },

  extractActor(payload: ContentRegisterPayload): string {
    return extractDomain(payload.url) || '';
  },

  buildCanonicalPayload(
    payload: ContentRegisterPayload,
  ): Record<string, unknown> {
    return {
      type: payload.type,
      url: payload.url,
      version: payload.version,
      author: payload.author,
      metadata: payload.metadata,
    };
  },
};

// Register built-in validators
registerContentValidator(polisPostValidator);
registerContentValidator(polisCommentValidator);
registerContentValidator(polisTagValidator);
registerContentValidator(polisAttestationValidator);
registerRelationshipValidator(polisBlessingValidator);

// ============================================================================
// UNIFIED PAYLOAD VALIDATION FUNCTIONS
// ============================================================================

/** Validates a ContentRegisterPayload (common fields + type-specific). */
export function validateContentRegisterPayload(
  payload: unknown,
): ValidationResult {
  const p = payload as Record<string, unknown>;
  if (!p || typeof p !== 'object' || Array.isArray(p)) {
    return { valid: false, error: 'Payload must be a JSON object' };
  }

  const requiredFields = ['type', 'url', 'version', 'author', 'signature'];
  for (const field of requiredFields) {
    if (!(field in p)) {
      return { valid: false, error: `Missing required field: ${field}` };
    }
  }

  if (typeof p.type !== 'string' || (p.type as string).length === 0) {
    return { valid: false, error: 'type must be a non-empty string' };
  }
  if (typeof p.url !== 'string' || !isValidHttpsUrl(p.url as string)) {
    return { valid: false, error: 'url must be a valid HTTPS URL' };
  }
  if (
    typeof p.version !== 'string' ||
    !isValidVersionHash(p.version as string)
  ) {
    return {
      valid: false,
      error:
        'version must be in format "sha256:" followed by 64 hex characters',
    };
  }
  if (typeof p.author !== 'string' || !isValidAuthor(p.author as string)) {
    return { valid: false, error: 'author must be a valid email address or domain' };
  }
  if (
    typeof p.signature !== 'string' ||
    (p.signature as string).length === 0
  ) {
    return { valid: false, error: 'signature must be a non-empty string' };
  }
  if ((p.signature as string).length > _sizeLimits.signatureMaxLength) {
    return {
      valid: false,
      error: `signature exceeds maximum length of ${_sizeLimits.signatureMaxLength} characters`,
    };
  }

  if (p.timestamp !== undefined && (typeof p.timestamp !== 'string' || p.timestamp === '')) {
    return { valid: false, error: 'timestamp must be a non-empty string' };
  }

  const marker = agentMarker(p);
  if (typeof marker === 'string') {
    return { valid: false, error: marker };
  }

  if (p.metadata !== undefined) {
    if (
      typeof p.metadata !== 'object' ||
      Array.isArray(p.metadata) ||
      p.metadata === null
    ) {
      return { valid: false, error: 'metadata must be a JSON object' };
    }
    if (JSON.stringify(p.metadata).length > _sizeLimits.metadataMaxBytes) {
      return {
        valid: false,
        error: `metadata exceeds maximum size of ${_sizeLimits.metadataMaxBytes} bytes`,
      };
    }
    // Optional, any type. A hash of the whole signed artifact,
    // which the DS lifts into its witness countersignature. Absent is fine and
    // always will be; present must name exact bytes, because a witness that
    // binds a malformed hash binds nothing.
    const artifactHash = (p.metadata as Record<string, unknown>).artifact_hash;
    if (
      artifactHash !== undefined &&
      (typeof artifactHash !== 'string' || !isValidVersionHash(artifactHash))
    ) {
      return {
        valid: false,
        error: 'metadata.artifact_hash must be "sha256:" followed by 64 hex characters',
      };
    }
  }

  const validator = getContentValidator(p.type as string);
  if (!validator) {
    return { valid: false, error: `Unknown content type: ${p.type}` };
  }

  return validator.validateRegister(p as unknown as ContentRegisterPayload);
}

/** Validates a ContentUnregisterPayload. */
export function validateContentUnregisterPayload(
  payload: unknown,
): ValidationResult {
  const p = payload as Record<string, unknown>;
  if (!p || typeof p !== 'object' || Array.isArray(p)) {
    return { valid: false, error: 'Payload must be a JSON object' };
  }

  // Timestamp required for replay defense (since 2026-05-18).
  const requiredFields = ['type', 'url', 'timestamp', 'signature'];
  for (const field of requiredFields) {
    if (!(field in p)) {
      return { valid: false, error: `Missing required field: ${field}` };
    }
  }

  if (typeof p.type !== 'string' || (p.type as string).length === 0) {
    return { valid: false, error: 'type must be a non-empty string' };
  }
  if (typeof p.url !== 'string' || !isValidHttpsUrl(p.url as string)) {
    return { valid: false, error: 'url must be a valid HTTPS URL' };
  }
  if (typeof p.timestamp !== 'string' || (p.timestamp as string).length === 0) {
    return { valid: false, error: 'timestamp must be a non-empty string' };
  }
  if (
    typeof p.signature !== 'string' ||
    (p.signature as string).length === 0
  ) {
    return { valid: false, error: 'signature must be a non-empty string' };
  }
  const marker = agentMarker(p);
  if (typeof marker === 'string') {
    return { valid: false, error: marker };
  }

  return { valid: true };
}

/** Validates a RelationshipUpdatePayload. */
export function validateRelationshipUpdatePayload(
  payload: unknown,
): ValidationResult {
  const p = payload as Record<string, unknown>;
  if (!p || typeof p !== 'object' || Array.isArray(p)) {
    return { valid: false, error: 'Payload must be a JSON object' };
  }

  // Timestamp required for replay defense (since 2026-05-18).
  const requiredFields = [
    'type',
    'source_url',
    'target_url',
    'action',
    'timestamp',
    'signature',
  ];
  for (const field of requiredFields) {
    if (!(field in p)) {
      return { valid: false, error: `Missing required field: ${field}` };
    }
  }

  // An optional agent marker — both halves or neither.
  const marker = relationshipMarker(p);
  if (typeof marker === 'string') {
    return { valid: false, error: marker };
  }

  const validator = getRelationshipValidator(p.type as string);
  if (!validator) {
    return { valid: false, error: `Unknown relationship type: ${p.type}` };
  }

  return validator.validateUpdate(
    p as unknown as RelationshipUpdatePayload,
    null,
  );
}

/**
 * Event types that clients can submit via stream-publish under polis.* namespace.
 *
 * Everything else in pub.polis.* is emitted by the DS itself, inside its own
 * handlers — post.published, comment.published, site.registered. The split is
 * not arbitrary: the DS emits when it is recording something IT did, and a
 * client publishes when the CLIENT is asserting something. Follows are
 * client-submitted because the follower is the one making the claim.
 *
 * pub.polis.actor.* is the same shape. site.registered is the DS recording a
 * registration it performed; actor.registered is an OPERATOR making a claim
 * about its own actors. The asserting party publishes; the DS witnesses.
 *
 * ⚠️ WIDENING THIS LIST MEANS THE DS ACCEPTS THE CLAIM, NOT THAT IT ENDORSES
 * IT. Anyone whose site is registered can publish pub.polis.actor.registered
 * claiming to be an operator — the signature binds the event to SOME domain,
 * and nothing here decides whether a reader should care about that domain. A
 * consumer must check the event's `actor` is an operator it recognises, and
 * then fetch that operator's registry file, which is what is authoritative.
 * The DS is a witness, not a gate; reading acceptance here as endorsement is
 * the mistake this comment exists to prevent.
 */
const POLIS_CLIENT_ALLOWED_TYPES = [
  'pub.polis.follow.announced',
  'pub.polis.follow.removed',
  'pub.polis.actor.registered',
  'pub.polis.actor.reregistered',
  'pub.polis.actor.withdrawn',
];

/** Validates a StreamPublishPayload. */
export function validateStreamPublishPayload(
  payload: unknown,
): ValidationResult {
  const p = payload as Record<string, unknown>;
  if (!p || typeof p !== 'object' || Array.isArray(p)) {
    return { valid: false, error: 'Payload must be a JSON object' };
  }

  if (typeof p.type !== 'string' || (p.type as string).length === 0) {
    return { valid: false, error: 'type must be a non-empty string' };
  }

  if (
    (p.type as string).startsWith('pub.polis.') &&
    !POLIS_CLIENT_ALLOWED_TYPES.includes(p.type as string)
  ) {
    return {
      valid: false,
      error: `Event type "${p.type}" is reserved for server-side emission. Client-allowed polis.* types: ${POLIS_CLIENT_ALLOWED_TYPES.join(', ')}`,
    };
  }

  if (typeof p.actor !== 'string' || (p.actor as string).length === 0) {
    return { valid: false, error: 'actor must be a non-empty string' };
  }
  if ((p.actor as string).includes('://')) {
    return { valid: false, error: 'actor should be a domain, not a URL' };
  }
  if (!/^[a-z0-9.-]+$/i.test(p.actor as string)) {
    return { valid: false, error: 'actor must be a valid domain format' };
  }

  if (
    typeof p.signature !== 'string' ||
    (p.signature as string).length === 0
  ) {
    return { valid: false, error: 'signature must be a non-empty string' };
  }

  if (
    !p.payload ||
    typeof p.payload !== 'object' ||
    Array.isArray(p.payload)
  ) {
    return { valid: false, error: 'payload must be a JSON object' };
  }

  const payloadSize = JSON.stringify(p.payload).length;
  if (payloadSize > _sizeLimits.streamPayloadMaxBytes) {
    return {
      valid: false,
      error: `payload exceeds ${_sizeLimits.streamPayloadMaxBytes} byte limit (${payloadSize} bytes)`,
    };
  }

  return { valid: true };
}

// ============================================================================
// STREAM EVENT BLOCK CHECKING
// ============================================================================
// Note: CORE_EVENT_TYPES has been removed. The operator policy file is now the
// single source of truth for which event types are allowed or blocked.
// Operators can block any event type via policy rules.

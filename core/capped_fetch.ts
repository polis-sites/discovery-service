/**
 * Polis Discovery Service - capped reads of tenant-controlled URLs
 *
 * Every body the DS reads from a URL a tenant controls goes through
 * `fetchCappedJSON`. A registered domain can serve anything at its
 * `.well-known/polis` or its following file, including a multi-gigabyte body;
 * reading it with a bare `response.json()` would pull the whole thing into
 * memory. The cap is enforced twice:
 *
 *   1. a declared `Content-Length` over the cap is refused before a single
 *      body byte is read, and
 *   2. the body is read through a counting reader that cancels the stream
 *      the moment the running total passes the cap, which catches a missing
 *      (chunked) or false `Content-Length`.
 *
 * An oversized body throws `ResponseTooLargeError`. Callers treat it exactly
 * as they treat an unreachable site.
 */

import { fetchFromSite } from './outbound.ts';

// ============================================================================
// CAPS
// ============================================================================
//
// Chosen from the fleet, measured 2026-09-27 over every site listed by
// https://ds.polis.pub/v1/sites/list (37 sites, all reachable):
//
//   .well-known/polis                              largest 1,792 bytes
//   content/pub.polis.core/follow/following.json   largest 3,330 bytes (22 follows)
//
// The well-known cap leaves ~140x headroom; the document grows mainly by one
// key-history entry per rotation, a few hundred bytes each. The following cap
// is larger because it grows with the number of sites a person follows: at the
// measured ~150 bytes per entry, 1 MiB holds about 7,000 follows.

/** Largest `.well-known/polis` body the DS will read. */
export const WELL_KNOWN_MAX_BYTES = 256 * 1024;

/** Largest following file body the DS will read. */
export const FOLLOWING_MAX_BYTES = 1024 * 1024;

// ============================================================================
// ERROR
// ============================================================================

/** Thrown when a tenant response is larger than the cap for its kind. */
export class ResponseTooLargeError extends Error {
  readonly url: string;
  readonly maxBytes: number;
  /** How the excess was detected. */
  readonly via: 'content-length' | 'stream';
  /** The declared length (content-length) or bytes read so far (stream). */
  readonly observedBytes: number;

  constructor(
    url: string,
    maxBytes: number,
    via: 'content-length' | 'stream',
    observedBytes: number,
  ) {
    super(
      via === 'content-length'
        ? `Response too large: Content-Length ${observedBytes} exceeds cap of ${maxBytes} bytes`
        : `Response too large: body passed cap of ${maxBytes} bytes`,
    );
    this.name = 'ResponseTooLargeError';
    this.url = url;
    this.maxBytes = maxBytes;
    this.via = via;
    this.observedBytes = observedBytes;
  }
}

// ============================================================================
// HELPER
// ============================================================================

export interface CappedFetchOptions {
  maxBytes: number;
  timeoutMs: number;
  headers?: Record<string, string>;
}

export type CappedJSONResult =
  | { ok: true; status: number; data: unknown }
  | { ok: false; status: number; statusText: string };

/**
 * Read a response body, refusing it if it is larger than `maxBytes`.
 * Exported for tests; production code calls `fetchCappedJSON`.
 */
export async function readCappedBody(
  response: Response,
  url: string,
  maxBytes: number,
): Promise<Uint8Array> {
  const declared = response.headers.get('content-length');
  if (declared !== null) {
    const n = Number(declared);
    if (Number.isFinite(n) && n > maxBytes) {
      await response.body?.cancel().catch(() => {});
      throw new ResponseTooLargeError(url, maxBytes, 'content-length', n);
    }
  }

  if (!response.body) return new Uint8Array(0);

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new ResponseTooLargeError(url, maxBytes, 'stream', total);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

/**
 * GET a tenant-controlled URL and parse its body as JSON, reading at most
 * `maxBytes`. A non-2xx response is returned (its body is discarded unread);
 * an oversized body throws `ResponseTooLargeError`; a network failure,
 * timeout, refused address (outbound.ts) or malformed JSON throws.
 */
export async function fetchCappedJSON(
  url: string,
  opts: CappedFetchOptions,
): Promise<CappedJSONResult> {
  const response = await fetchFromSite(url, {
    headers: opts.headers ?? { 'Accept': 'application/json' },
    timeoutMs: opts.timeoutMs,
  });
  if (!response.ok) {
    await response.body?.cancel().catch(() => {});
    return { ok: false, status: response.status, statusText: response.statusText };
  }
  const bytes = await readCappedBody(response, url, opts.maxBytes);
  const data = JSON.parse(new TextDecoder().decode(bytes));
  return { ok: true, status: response.status, data };
}

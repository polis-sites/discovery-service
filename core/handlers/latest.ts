// =============================================================================
// HANDBOOK TRAIL MARKER — DS-to-stream thread (latest comment, Path B)
// =============================================================================
// This file is the DS endpoint for "what is the single most-recent comment on
// this post?" A v4 (stream-shape) site's public pages ask for it lazily, through
// the site's GET /api/v1/stream/focus-comment, when a reader enters read-focus
// mode on a post; the site then fetches that one comment's body from its
// origin and shows it — exactly one comment, blessed or not. The full thread
// stays at the origin site. Without this endpoint the stream could only show
// blessed comments the serving site tracks locally; unblessed comments (and
// cross-tenant comments) would be invisible.
//
// Trail across files (DS-to-stream, latest comment):
//   webapp side    — webapp/internal/server/handlers_stream.go (handleStreamFocusComment)
//   DS client      — cli-go/pkg/discovery/client.go (FetchLatestCommentsCtx)
//   DS endpoint    — this file (getLatestComments)
//   sibling        — core/handlers/counts.ts (the total-count badge)
// =============================================================================

/**
 * Polis Discovery Service - Latest Comment Handler
 *
 * Pure business logic for the POST /v1/content/comments/latest endpoint.
 *
 * Returns, per target post URL, the single most-recent comment's coordinates
 * (url, author domain, published timestamp, version) — regardless of blessing
 * status. The webapp uses this to show exactly one comment in read-focus mode.
 *
 * Design mirrors counts.ts: stateless, query-time, no materialized table. The
 * composite partial expression index `idx_ds_content_metadata_latest_comment`
 * makes the DISTINCT ON pick a no-sort index scan.
 */

import type { StorageAdapter, LatestComment } from '../storage.ts';
import { normalizeUrl } from '../validation.ts';

/** Maximum number of URLs accepted in a single latest-comment request. */
export const LATEST_COMMENTS_MAX_URLS = 50;

export interface LatestCommentsPayload {
  urls: string[];
}

export interface LatestCommentsResult {
  /**
   * Latest comment per post URL, keyed by normalized post URL. Posts with
   * no comments are omitted to keep the payload small — callers treat a
   * missing key as "no comment".
   */
  latest: Record<string, LatestComment>;
}

export interface LatestCommentsError {
  error: string;
  code: 'INVALID_PAYLOAD';
}

/**
 * Resolve the latest comment for a batch of post URLs.
 *
 * Validates the payload, normalizes every input URL to its canonical form
 * (so callers sending .html URLs match the .md form DS stored at register
 * time), and delegates to the storage adapter. Empty input short-circuits
 * without touching storage.
 */
export async function getLatestComments(
  storage: StorageAdapter,
  payload: unknown,
): Promise<LatestCommentsResult | LatestCommentsError> {
  // Shape validation
  if (!payload || typeof payload !== 'object') {
    return { error: 'Body must be a JSON object', code: 'INVALID_PAYLOAD' };
  }
  const body = payload as { urls?: unknown };
  if (!Array.isArray(body.urls)) {
    return { error: 'urls must be an array', code: 'INVALID_PAYLOAD' };
  }
  if (body.urls.length > LATEST_COMMENTS_MAX_URLS) {
    return {
      error: `urls length ${body.urls.length} exceeds cap of ${LATEST_COMMENTS_MAX_URLS}`,
      code: 'INVALID_PAYLOAD',
    };
  }
  for (const u of body.urls) {
    if (typeof u !== 'string') {
      return { error: 'urls entries must be strings', code: 'INVALID_PAYLOAD' };
    }
  }

  // Empty input short-circuit — no DB roundtrip.
  if (body.urls.length === 0) {
    return { latest: {} };
  }

  // Normalize every URL to the canonical form DS stored (.html → .md,
  // backslash → forward slash). Mirrors counts.ts — the single most likely
  // bug in the wiring is a .html/.md or mount/content-path mismatch, so we
  // normalize belt-and-braces on both sides.
  const normalized = (body.urls as string[]).map(normalizeUrl);
  const uniqueUrls = Array.from(new Set(normalized));

  const latest = await storage.getLatestComments(uniqueUrls);

  // Materialize as a plain object for JSON serialization.
  const out: Record<string, LatestComment> = {};
  for (const [url, info] of latest) {
    out[url] = info;
  }
  return { latest: out };
}

// =============================================================================
// HANDBOOK TRAIL MARKER — DS-to-stream thread (aggregation, Path B)
// =============================================================================
// This file is the DS endpoint for cross-tenant comment-count aggregation.
// The webapp batches up to 50 post URLs per request and stamps the returned
// counts onto stream items as they render. Without this aggregation, every
// post from another tenant would show "0 comments" in your stream — because
// your site only knows its own local blessed-comment state.
//
// Trail across files (DS-to-stream, aggregation):
//   webapp side    — webapp/internal/server/handlers_stream.go (populateCrossTenantCommentCounts)
//   DS endpoint    — this file (getCommentCounts)
//
// Pull the thread:
//   github.com/polis-sites/polis/blob/main/docs/handbook/ds-to-stream.md  (tour)
//   github.com/polis-sites/polis/blob/main/docs/ds/developer/api-reference.md (POST /v1/content/comments/counts)
//   github.com/polis-sites/polis/blob/main/AGENTS.md                      (map)
// =============================================================================

/**
 * Polis Discovery Service - Comment Count Aggregation Handler
 *
 * Pure business logic for the POST /v1/content/comments/counts endpoint.
 *
 * Aggregates total comment counts per target post URL. Used by the
 * webapp's stream view to populate the cross-tenant comment-count badge
 * on each post entry. The badge would otherwise always show "0" for
 * posts authored by other tenants, since each tenant only knows its own
 * local blessed-comment state.
 *
 * Design: keep it stateless and query-time aggregated. No materialized
 * counter table to maintain. The partial expression index
 * `idx_ds_content_metadata_in_reply_to_active` makes the aggregation
 * cheap (single index scan per batch).
 */

import type { StorageAdapter } from '../storage.ts';
import { normalizeUrl } from '../validation.ts';

/** Maximum number of URLs accepted in a single counts request. */
export const COMMENT_COUNTS_MAX_URLS = 50;

export interface CommentCountsPayload {
  urls: string[];
}

export interface CommentCountsResult {
  /**
   * Total comment counts keyed by normalized post URL. URLs with zero
   * comments are omitted to keep the payload small — callers default
   * missing keys to zero.
   */
  counts: Record<string, number>;
}

export interface CommentCountsError {
  error: string;
  code: 'INVALID_PAYLOAD';
}

/**
 * Aggregate comment counts for a batch of post URLs.
 *
 * Validates the payload, normalizes every input URL to its canonical
 * form (so callers sending .html URLs match the .md form DS stored at
 * register time), and delegates to the storage adapter for the actual
 * aggregation. Empty input short-circuits without touching storage.
 */
export async function getCommentCounts(
  storage: StorageAdapter,
  payload: unknown,
): Promise<CommentCountsResult | CommentCountsError> {
  // Shape validation
  if (!payload || typeof payload !== 'object') {
    return { error: 'Body must be a JSON object', code: 'INVALID_PAYLOAD' };
  }
  const body = payload as { urls?: unknown };
  if (!Array.isArray(body.urls)) {
    return { error: 'urls must be an array', code: 'INVALID_PAYLOAD' };
  }
  if (body.urls.length > COMMENT_COUNTS_MAX_URLS) {
    return {
      error: `urls length ${body.urls.length} exceeds cap of ${COMMENT_COUNTS_MAX_URLS}`,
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
    return { counts: {} };
  }

  // Normalize every URL to the canonical form DS stored (.html → .md,
  // backslash → forward slash). Without this, a webapp that sends
  // .html URLs from its feed cache would never match the .md URLs DS
  // stored at register time, and every lookup would return zero. This
  // is the single most likely bug in the wiring, so we normalize
  // belt-and-braces on both sides.
  const normalized = (body.urls as string[]).map(normalizeUrl);

  // De-dup to avoid sending the same URL twice in the IN-list. Order
  // is irrelevant — the result is a map.
  const uniqueUrls = Array.from(new Set(normalized));

  const counts = await storage.getCommentCounts(uniqueUrls);

  // Materialize as a plain object for JSON serialization, dropping
  // zero entries (shouldn't appear in the map but defensive).
  const out: Record<string, number> = {};
  for (const [url, total] of counts) {
    if (total > 0) out[url] = total;
  }
  return { counts: out };
}

/**
 * Polis Discovery Service - Followed-Targets Handler
 *
 * Pure business logic for the GET /v1/relationships/followed endpoint.
 *
 * Returns the set of target domains an actor currently follows, computed
 * across the hot `ds_events` table AND `ds_events_archive` (see
 * StorageAdapter.followedTargets) so follows whose announce aged past the
 * retention window still count.
 *
 * This is the durable, archive-complete follow analog of the content path's
 * registered-URL read. polis.pub's background jobs
 * (https://github.com/polis-sites/polis/blob/main/docs/general/concepts/actors.md) use it twice:
 * Clerk counts the returned set, to report a mismatch, and Chaplain compares it
 * with following.json to decide what (if anything) to re-announce. Both reading the same set is what keeps them from drifting as
 * follow events age out of the hot table.
 *
 * Design: keep it stateless and query-time computed. No materialized follow
 * table to maintain — the union query is index-backed (idx_ds_events_type_actor,
 * inherited by the archive table) and follow volumes are tiny.
 */

import type { StorageAdapter } from '../storage.ts';

export interface FollowedTargetsResult {
  /** Distinct target domains the actor currently follows (their latest follow event is an announcement). */
  targets: string[];
}

export interface FollowedTargetsError {
  error: string;
  code: 'INVALID_ACTOR';
}

/**
 * Resolve the set of target domains `actor` currently follows.
 *
 * Validates that `actor` is a non-empty string, delegates to the storage
 * adapter for the hot+archive aggregation, and returns the target list.
 */
export async function getFollowedTargets(
  storage: StorageAdapter,
  actor: unknown,
): Promise<FollowedTargetsResult | FollowedTargetsError> {
  if (typeof actor !== 'string' || actor.trim() === '') {
    return { error: 'actor query parameter is required', code: 'INVALID_ACTOR' };
  }

  // Events store their actor lowercased (emitEvent), so a query must too.
  const targets = await storage.followedTargets(actor.trim().toLowerCase());
  return { targets };
}

/**
 * Polis Discovery Service - Storage Adapter Interface
 *
 * Platform-independent interface for all database operations.
 * Implementation: PostgresStorage (server/src/postgres-storage.ts).
 */

import type {
  ContentRecord,
  RelationshipRecord,
  StreamEvent,
  RegisteredSiteRow,
  KeyHistoryRecord,
  WitnessedKeyRecord,
  RateLimitResult,
  ContentQueryFilters,
  RelationshipQueryFilters,
  StreamQueryFilters,
  StreamUnifiedFilters,
  SiteListFilters,
  SiteListResult,
} from './types.ts';

import type { OperatorPolicy, OperatorPolicyChanges, PolicyPlacement } from './handlers/admin.ts';

/**
 * The single most-recent comment on a post, as returned by getLatestComments.
 * `published` is the comment's frontmatter timestamp (metadata->>'timestamp');
 * it may be null for legacy comments registered without one.
 */
export interface LatestComment {
  url: string;
  author_domain: string;
  published: string | null;
  version: string;
}

/**
 * One live projection claim: a source site's `pub.polis.attestation.projection`
 * record naming a display origin, registered here and not withdrawn. The DS
 * records and witnesses it; it never fetches the display origin's own half
 * (`/.well-known/polis-projection`), which is a verifier's to check.
 */
export interface ProjectionClaim {
  /** The issuing (source) site's domain, as registered. */
  source: string;
  /** The display origin the record names, e.g. https://vdibart.com. */
  display: string;
  /** The attestation record's URL. */
  url: string;
  /** Its current_version. */
  version: string;
  /** When this DS first registered it. */
  registered_at: string;
  /** This DS's witness over the registration, when it signed one. */
  service_attestation: string | null;
}

// ============================================================================
// SITE TYPES
// ============================================================================

export interface NewSiteInput {
  domain: string;
  registry_url: string;
  email: string | null;
  author_name: string | null;
  description: string | null;
  registration_version: number;
  registration_payload: Record<string, unknown>;
  owner_signature: string;
  service_attestation: string;
}

// ============================================================================
// CONTENT TYPES
// ============================================================================

export interface NewContentInput {
  type: string;
  url: string;
  version: string;
  actor: string;
  author: string;
  signature: string;
  signature_verified: boolean;
  key_id: number;
  metadata: Record<string, unknown>;
  /**
   * This DS's countersignature over the registration, the key
   * it was made with, and the DS clock it carries. Mirrors
   * ds_registered_sites.service_attestation / attestation_key_id. Null when the
   * DS did not witness. ⚠️ Overwritten by a re-registration, so only the
   * CURRENT version's witness is ever held here.
   */
  service_attestation?: string | null;
  attestation_key_id?: string | null;
  attested_at?: string | null;
  /** The time inside the signed request (ISO 8601), or null when it carried none. */
  signed_at?: string | null;
}

/** What decides whether a new registration for a row is newer than what the DS holds. Never served. */
export interface ContentRegistrationState {
  status: string;
  signature: string;
  last_signed_at: string | null;
  service_attestation: string | null;
  attestation_key_id: string | null;
  attested_at: string | null;
}

// ============================================================================
// RELATIONSHIP TYPES
// ============================================================================

export interface NewRelationshipInput {
  type: string;
  source_url: string;
  target_url: string;
  actor: string;
  status: string;
  signature: string | null;
  metadata: Record<string, unknown>;
}

// ============================================================================
// EVENT TYPES
// ============================================================================

export interface NewEventInput {
  type: string;
  actor: string;
  signature: string;
  payload: Record<string, unknown>;
  /**
   * REQUIRED, not optional, and that is the control: an
   * insert path that forgot them would not compile, so there is no second,
   * quieter way into ds_events that skips recording. Build them with
   * `eventProvenance` (stream.ts), never by hand.
   */
  signed_by: string;
  principal: string;
  authority: string;
}

/** A custody grant found in the DS's own registration rows. */
export interface CustodyGrantRow {
  /** The grant's registered content URL — the value recorded as `authority`. */
  url: string;
  /** Whether a withdrawal naming that URL is also registered. */
  withdrawn: boolean;
}

// ============================================================================
// STORAGE ADAPTER INTERFACE
// ============================================================================

/**
 * StorageAdapter abstracts all database operations for the discovery service.
 *
 * Each method corresponds to a specific database interaction used by the
 * core handlers. Implementations must handle error cases and return null/empty
 * for "not found" scenarios rather than throwing.
 */
export interface StorageAdapter {
  // ── Lifecycle ────────────────────────────────────────────────────────

  /** Drain in-flight queries and close the underlying connection pool.
   *  Called from the SIGTERM handler so Fly deploys don't leave dangling
   *  connections or half-completed inserts (audit logs, events). */
  close(): Promise<void>;

  // ── Sites ────────────────────────────────────────────────────────────

  /** Get a registered site by domain. Returns null if not found. */
  getSiteByDomain(domain: string): Promise<RegisteredSiteRow | null>;

  /** Create or update a site registration. Returns the upserted row. */
  upsertSite(site: NewSiteInput): Promise<RegisteredSiteRow>;

  /** Delete a site registration. Its key history and content stay (unregisterSite). */
  deleteSite(domain: string): Promise<void>;

  /** Get the total number of registered sites. */
  getSiteCount(): Promise<number>;

  /**
   * List registered sites with pagination, sort, and substring search.
   * Powers GET /v1/sites/list. Sourced from the
   * ds_sites_with_activity view — does NOT return the email column.
   *
   * Cursor encoding is implementation-defined; callers treat it as
   * opaque. Returns null next_cursor when the page is the last one.
   */
  listSites(filters: SiteListFilters): Promise<SiteListResult>;

  /** Read one of the service's own tables; rejects when it can't. Readiness and database latency use it. */
  ping(): Promise<void>;

  // ── Key History ────────────────────────────────────────────────────

  /** Insert a new key history entry. Returns the new key_id. */
  insertKeyHistory(domain: string, publicKey: string, validFrom: Date, transitionSig: string | null): Promise<number>;

  /** Get the current active key for a domain (valid_until IS NULL). */
  getCurrentKey(domain: string): Promise<KeyHistoryRecord | null>;

  /** Get the full key history for a domain, ordered by valid_from ASC. */
  getKeyHistory(domain: string): Promise<WitnessedKeyRecord[]>;

  /** Close a key by setting its valid_until timestamp. */
  closeKey(keyId: number, validUntil: Date): Promise<void>;

  /**
   * Atomically close the old key and insert a new one. Returns the new key_id,
   * or null, changing nothing, when the old key is no longer the open one.
   */
  rotateKey(oldKeyId: number, domain: string, newPublicKey: string, now: Date, transitionSig: string): Promise<number | null>;

  /** Whether a domain other than this one holds, or ever held, the key. */
  keyKnownElsewhere(publicKey: string, domain: string): Promise<boolean>;

  // ── Content ──────────────────────────────────────────────────────────

  /** Get a content record by type + URL. Returns null if not found. */
  getContentByTypeAndUrl(type: string, url: string): Promise<ContentRecord | null>;

  /** Query content with filters, ordered by updated_at DESC. */
  queryContent(filters: ContentQueryFilters): Promise<ContentRecord[]>;

  /**
   * Create or update a content record. Returns the upserted row, or null when
   * the row already there is newer: a request with a signed time must be later
   * than the last one accepted, and one without may not revive a row that is
   * not active. The test and the write are one statement.
   */
  upsertContent(content: NewContentInput): Promise<ContentRecord | null>;

  /** The registration a row holds, or null when there is no row. */
  getContentRegistrationState(type: string, url: string): Promise<ContentRegistrationState | null>;

  /** Every signature kept on an event this actor's registrations of `url` produced, archive included. */
  listRegistrationSignatures(actor: string, url: string): Promise<string[]>;

  /** The signature on every registration event of a site, archive included. Empty: never registered here. */
  listSiteRegistrationSignatures(domain: string): Promise<string[]>;

  /** Hard-delete a content record by type + URL. */
  deleteContent(type: string, url: string): Promise<void>;

  /**
   * Soft-delete a content record (set status='removed', removed_at=NOW()).
   * False, and nothing changed, when a request signed later than `signedAt` was
   * already accepted for it.
   */
  softDeleteContent(type: string, url: string, signedAt: string): Promise<boolean>;

  /** Unpublish a content record (set status='unpublished', removed_at=NOW()). False as for softDeleteContent. */
  unpublishContent(type: string, url: string, signedAt: string): Promise<boolean>;

  /**
   * Cascade blessing status changes when a post is unpublished.
   * - Blessed (granted) comments → orphaned
   * - Pending comments → denied
   * Returns counts of affected rows.
   */
  orphanBlessingsForPost(postUrl: string): Promise<{ orphaned: number; denied: number }>;

  /**
   * Reset a comment's blessing relationship to 'pending'.
   *
   * Used on comment unpublish: the reset makes a republish a fresh REQUEST, for
   * the post author's own site to decide. ⛔ Nothing here evaluates a rule —
   * this service decides no blessing for a user; it records
   * the request and wakes the post author.
   */
  resetCommentBlessing(commentUrl: string): Promise<void>;

  // ── Relationships ────────────────────────────────────────────────────

  /**
   * Get a relationship by type + source_url + target_url.
   * Returns null if not found.
   */
  getRelationship(
    type: string,
    sourceUrl: string,
    targetUrl: string,
  ): Promise<(RelationshipRecord & { last_signed_at?: string | null }) | null>;

  /** Query relationships with filters, ordered by updated_at DESC. */
  queryRelationships(filters: RelationshipQueryFilters): Promise<RelationshipRecord[]>;

  /**
   * Insert or replace a relationship. ⛔ A `pending` one never replaces a
   * decision (`granted`, `denied`): the row as decided is returned instead.
   */
  upsertRelationship(rel: NewRelationshipInput): Promise<RelationshipRecord>;

  /**
   * Update only the status and signature of an existing relationship.
   * Returns the updated row or null if not found.
   * If expectedStatus is provided, only updates if the current status matches (TOCTOU guard).
   * signedAt is the time inside the signed decision; a row that already took a decision
   * signed at that time or later is not updated.
   */
  updateRelationshipStatus(
    type: string,
    sourceUrl: string,
    targetUrl: string,
    status: string,
    signature: string,
    signedAt: string,
    expectedStatus?: string,
  ): Promise<RelationshipRecord | null>;

  /**
   * Delete all relationships involving a content URL (as source or target).
   * Used for cascade cleanup on content unregister.
   */
  deleteRelationshipsForContent(url: string): Promise<void>;

  /**
   * Get total comment counts grouped by target post URL.
   *
   * Counts rows in ds_content_metadata with type='pub.polis.comment' and
   * status='active' whose metadata->>'in_reply_to' is in the given URL set,
   * grouped by that URL. URLs are matched verbatim — callers must
   * pre-normalize (use normalizeUrl from validation.ts) so the lookup hits
   * the canonical form DS stored at register time.
   *
   * Returns a map of post URL → total count. URLs without comments are
   * omitted (callers default missing keys to zero). Empty input returns
   * an empty map without hitting the database.
   *
   * Powers POST /v1/content/comments/counts.
   */
  getCommentCounts(urls: string[]): Promise<Map<string, number>>;

  /**
   * Get the single most-recent comment for each target post URL.
   *
   * For each in_reply_to URL in the set, returns the comment with the
   * greatest published timestamp (metadata->>'timestamp'), falling back to
   * created_at as a tiebreaker — regardless of blessing status. URLs are
   * matched verbatim — callers must pre-normalize (use normalizeUrl from
   * validation.ts). Posts without comments are omitted (callers treat a
   * missing key as "no comment"). Empty input returns an empty map without
   * hitting the database.
   *
   * Powers POST /v1/content/comments/latest (stream read-focus mode).
   */
  getLatestComments(urls: string[]): Promise<Map<string, LatestComment>>;

  /**
   * The live projection claims for one source domain or one display origin
   * (exactly one of the two), newest first, at most 100. A claim is live while
   * no active withdrawal from the same issuer names its URL. Powers
   * GET /v1/projections.
   */
  /** Live projection claims by source, by display, or every one (all: newest first, capped at 1000). */
  listProjections(filter: { source?: string; display?: string; all?: boolean }): Promise<ProjectionClaim[]>;

  // ── Stream / Events ──────────────────────────────────────────────────

  /** Query stream events after a cursor with filters. */
  queryEvents(filters: StreamQueryFilters): Promise<StreamEvent[]>;

  /** Query stream events with OR-combined filters (unified mode). */
  queryEventsUnified(filters: StreamUnifiedFilters): Promise<StreamEvent[]>;

  /**
   * Distinct target domains an actor currently follows, computed across the
   * hot `ds_events` table AND the `ds_events_archive` table so retention
   * pruning can't undercount. A target is "followed" when its net
   * (pub.polis.follow.announced minus pub.polis.follow.removed) is >= 1.
   *
   * This is the durable, archive-complete follow analog of the content
   * path's registered-URL read: Clerk counts the returned set for parity and
   * Chaplain diffs it against following.json, so neither drifts as follow
   * announce events age out of the hot table. Each target is judged by its latest
   * event alone, so sending an old announcement again can't keep a follow standing.
   *
   * Powers GET /v1/relationships/followed.
   */
  followedTargets(actor: string): Promise<string[]>;

  /**
   * The signatures on an actor's events of one type, recent and archived; with a
   * payload, only the events that carry exactly it.
   */
  listEventSignatures(actor: string, type: string, payload?: Record<string, unknown>): Promise<string[]>;

  /** The signed time of the last follow or unfollow of a target an actor published; null when there is none. */
  lastFollowSignedAt(actor: string, target: string): Promise<string | null>;

  /** Insert a new stream event. Returns the inserted event or null on failure. */
  insertEvent(event: NewEventInput): Promise<StreamEvent | null>;

  /**
   * Find a `pub.polis.attestation.custody-grant` that
   * `principal` registered naming `agent` (https://<agent>) as its subject,
   * answered from registration rows alone: no fetch, no cache.
   *
   * Prefers a grant that is not withdrawn; otherwise returns the newest
   * withdrawn one. Returns null when there is none. ⚠️ THROWS when the rows
   * could not be read — the caller records `unknown`, which is "could not
   * look" and must never collapse into `none`.
   */
  findCustodyGrant(principal: string, agent: string): Promise<CustodyGrantRow | null>;

  /**
   * The `pub.polis.attestation.grant` registered at
   * `grantUrl` with `principal` as its issuer, and whether a registered
   * withdrawal names it. Answered from registration rows alone, in the shape of
   * findCustodyGrant but keyed by the URL a marker cites.
   *
   * Returns null when no such active grant row exists. ⚠️ THROWS when the rows
   * could not be read — the caller records `unknown`, never `not-found`.
   */
  findAgentGrant(principal: string, grantUrl: string): Promise<{ url: string; withdrawn: boolean } | null>;

  /** Get stream health stats: latest_cursor, oldest_cursor, event_count. */
  getStreamHealth(): Promise<{
    latest_cursor: string;
    oldest_cursor: string;
    event_count: number;
  }>;

  /** Hard-delete events matching filters (admin purge). Returns deleted count. */
  purgeEvents(filters: {
    actor?: string;
    type?: string;
    before?: string;
  }): Promise<number>;

  // ── Admin / Operator Policies ────────────────────────────────────────

  /** Every operator policy in EVALUATION order: position ascending, ties by
   *  id (a row with no position reads as position = id). Used by the policy
   *  cache; returns the full set, no pagination. */
  getOperatorPolicies(): Promise<OperatorPolicy[]>;

  /** Paginated listing for the admin API, in the same order: up to `limit`
   *  policies after the (position, id) keyset `after`. */
  listOperatorPolicies(opts: { limit: number; after?: { position: number; id: number } }): Promise<OperatorPolicy[]>;

  /** Add an operator policy rule at `placement` (default: last). Returns the
   *  new row's id and position. Throws UnknownPolicyError when `before`
   *  names no row. Stores the text as given: callers validate. */
  addOperatorPolicy(policy: string, reason?: string, placement?: PolicyPlacement): Promise<{ id: number; position: number }>;

  /** Remove an operator policy by id. False when no such row. */
  removeOperatorPolicy(id: number): Promise<boolean>;

  /** Remove all operator policies whose policy text matches `rule`
   *  case-insensitively. Returns the number of rows deleted. Used by
   *  unblockDomain to atomically remove every rule produced by a prior
   *  blockDomain call (vs. iterating + N round-trips). */
  removeOperatorPoliciesByRule(rule: string): Promise<number>;

  /** Change one operator policy (state, rule, reason, place). False when no
   *  such row (nothing changed). Throws UnknownPolicyError for a `before`
   *  that names no row. */
  updateOperatorPolicy(id: number, changes: OperatorPolicyChanges): Promise<boolean>;

  // ── Rate Limiting ────────────────────────────────────────────────────

  /**
   * Increment and check rate limit for a key+endpoint pair. The key is a
   * site's domain, or for a per-client limit the 'client:<hash>' key from
   * server/src/client-key.ts: ⛔ never a client address, because the row is
   * stored. Returns whether the request is allowed, the current count,
   * and retry-after info if exceeded.
   */
  checkRateLimit(
    domain: string,
    endpoint: string,
    limit: number,
    windowSeconds: number,
  ): Promise<RateLimitResult>;

  /**
   * Per-domain content quota, reported in the checkRateLimit
   * shape so a refusal takes the same 429 path. Counts the ds_content_metadata
   * rows `actor` CREATED in the last `windowDays`, in EVERY status: an
   * unpublished row still occupies the index, so counting only active rows
   * would let a writer unpublish its way past the quota. Read-only — nothing is
   * incremented and nothing is deleted. At or over `limit`, retry_after_seconds
   * is when enough of the domain's oldest in-window rows age out for one more
   * row to fit.
   */
  checkContentQuota(actor: string, limit: number, windowDays: number): Promise<RateLimitResult>;

  /** Delete rate limit records whose window started more than `retentionHours` ago (and any old raw-address row). Returns rows deleted. */
  cleanupRateLimits(retentionHours: number): Promise<number>;

  /** Archive events older than the given number of days. Returns count of archived events. */
  archiveEvents(archiveAfterDays: number): Promise<number>;

  /** Insert an admin audit log entry. */
  insertAuditLog(entry: {
    action: string;
    params: Record<string, unknown>;
    ip: string;
    result: 'success' | 'refused' | 'not_found' | 'error';
    detail?: string;
  }): Promise<void>;

  // ── DS Key Management ──────────────────────────────────────────────

  /** Get a DS key by key_id. Returns null if not found. */
  getDSKey(keyId: string): Promise<{ key_id: string; public_key: string; active: boolean } | null>;

  /** Insert a new DS key record. */
  insertDSKey(keyId: string, publicKey: string): Promise<void>;

  /** Deactivate a DS key (set active = false). */
  deactivateDSKey(keyId: string): Promise<void>;

  /** Update attestation_key_id on a registered site. */
  setAttestationKeyId(domain: string, keyId: string): Promise<void>;

  /**
   * Atomically register a site: upsert site, insert key history (if new), and set attestation key ID.
   * All three operations run in a single transaction to prevent partial state.
   */
  registerSiteAtomic(
    site: NewSiteInput,
    publicKey: string,
    dsKeyId: string,
    isNew: boolean,
  ): Promise<import('./types.ts').RegisteredSiteRow>;

}

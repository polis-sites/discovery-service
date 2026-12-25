/**
 * Polis Discovery Service - Core Type Definitions
 *
 * The types the handlers, the storage and the server share.
 *
 * Table references:
 *   ds_content_metadata      - unified content store
 *   ds_relationship_metadata - relationships between content
 *   ds_registered_sites      - site registration
 *   ds_events                - discovery stream event log
 *   ds_operator_policies     - the operator's rules
 *   admin_rate_limits        - rate limits (per domain, and per client under a salted hash)
 */

// ============================================================================
// UNIFIED CONTENT TYPES
// ============================================================================

export interface ContentRegisterPayload {
  type: string;
  url: string;
  version: string;
  author: string;
  metadata: Record<string, unknown>;
  /**
   * When this request was signed (ISO 8601, within ±5 minutes). Present, it is
   * inside the signed bytes and selects the current form; absent, the request
   * is in the older form, which signs no time of its own.
   */
  timestamp?: string;
  signature: string;
  /** A user agent's marker (delegation.md §7): both or neither, inside the signed bytes. */
  agent?: string;
  grant?: string;
}

export interface ContentUnregisterPayload {
  type: string;
  url: string;
  // Since 2026-05-18: timestamp + freshness window prevents
  // signature replay. ISO 8601, validated within ±5min of server
  // clock. Older clients that don't send this field fail
  // verification — alpha breaking change, intentional.
  timestamp: string;
  signature: string;
  /** A user agent's marker (delegation.md §7): both or neither, inside the signed bytes. */
  agent?: string;
  grant?: string;
}

export interface ContentRecord {
  id: number;
  type: string;
  url: string;
  version: string;
  actor: string;
  author: string;
  signature: string;
  signature_verified: boolean;
  key_id: number;
  metadata: Record<string, unknown>;
  status: string;
  removed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ContentCheckResponse {
  exists: boolean;
  type: string;
  url: string;
  version?: string;
  actor?: string;
}

export interface ContentQueryResponse {
  count: number;
  records: ContentRecord[];
}

export interface ContentRegisterSuccessResponse {
  success: true;
  message: string;
  type: string;
  url: string;
  status: 'created' | 'updated';
  relationship_status?: string;
  /** The DS's countersignature over this registration. Never required. */
  witness?: Record<string, string>;
}

// ============================================================================
// UNIFIED RELATIONSHIP TYPES
// ============================================================================

export interface RelationshipUpdatePayload {
  type: string;
  source_url: string;
  target_url: string;
  action: string;
  // Since 2026-05-18: timestamp + freshness window prevents
  // signature replay. Captured grant signature replayed after a
  // later deny would have reverted to granted — now rejected if
  // timestamp is >5min old.
  timestamp: string;
  signature: string;
}

export interface RelationshipRecord {
  id: number;
  type: string;
  source_url: string;
  target_url: string;
  actor: string;
  status: string | null;
  signature: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface RelationshipQueryResponse {
  count: number;
  records: RelationshipRecord[];
}

// ============================================================================
// ERROR / SUCCESS RESPONSES
// ============================================================================

export interface ErrorResponse {
  error: string;
  code?: string;
}

export interface SuccessResponse {
  success: boolean;
  message: string;
}

// ============================================================================
// VALIDATION RESULT
// ============================================================================

export interface ValidationResult {
  valid: boolean;
  error?: string;
}

// ============================================================================
// SITE REGISTRATION TYPES
// ============================================================================

export interface SiteRegisterPayload {
  version: number;
  action: 'register';
  domain: string;
  signature: string;
  email?: string;
  author_name?: string;
  description?: string;
}

export interface SiteUnregisterPayload {
  version: number;
  action: 'unregister';
  domain: string;
  // Since 2026-05-18: timestamp + freshness window prevents
  // signature replay. A captured unregister signature could
  // otherwise be replayed to delete a re-registered site row.
  timestamp: string;
  signature: string;
}

export interface RegisteredSiteRow {
  id: number;
  domain: string;
  registry_url: string;
  email: string | null;
  author_name: string | null;
  description: string | null;
  registration_version: number;
  registration_payload: object;
  owner_signature: string;
  service_attestation: string;
  attestation_key_id: string | null;
  created_at: string;
  updated_at: string;
}

// SITE DIRECTORY
//
// SiteListRow is the row shape returned by listSites(). Sourced from
// the ds_sites_with_activity view (canonical schema +
// migrations/016_sites_with_activity_view.sql). Deliberately omits
// the `email` column — site-list responses must not leak operator
// email addresses, and the view excludes it at the source for
// defense-in-depth.
//
// Type note: `id` and `post_count` are typed as `string` because the
// underlying columns are BIGINT and the postgres.js driver returns
// BIGINTs as JS strings by default to preserve precision past 2^53.
// They flow through JSON.stringify unchanged, so wire consumers see
// them as JSON strings too — Go clients that expect numbers will
// fail to unmarshal. If you need numeric values in TS, parse with
// Number() at the call site and accept the precision ceiling.
export interface SiteListRow {
  id: string;
  domain: string;
  registry_url: string;
  author_name: string | null;
  description: string | null;
  created_at: string;
  updated_at: string;
  last_active_at: string | null;
  post_count: string;
  // The actor's most-recent active post (NULL when
  // the actor has no posts yet). Sourced from a LATERAL join inside
  // the ds_sites_with_activity view so the directory listing can
  // render the .recent-post-attached chrome on each profile entry
  // without a second round-trip.
  recent_post_url: string | null;
  recent_post_title: string | null;
  recent_post_published_at: string | null;
}

export type SiteListSort = 'name' | 'activity';

/**
 * Which sites a read is limited to, as the operator's listing rules decide
 * (core/listing.ts): `only` these domains, or every domain `except` these.
 * Domains are lowercase. Absent on a filter = no limit.
 *
 * `except_under` (present only when an operator rule denies a domain with its
 * subdomains) leaves out each of these domains and every name under it, save
 * the ones in `still_listed`, which an earlier rule allowed by name.
 */
export type ListingFilter =
  | { only: string[] }
  | { except: string[]; except_under?: string[]; still_listed?: string[] };

export interface SiteListFilters {
  // base64-url-encoded JSON cursor. Format depends on sort:
  //   sort=name     → { name: string, domain: string }
  //   sort=activity → { snapshot: string, last_active: string|null, domain: string }
  // The snapshot is captured on the first request and pinned in the
  // cursor for stability under writes (so a freshly-active actor
  // doesn't shift the page boundary mid-paginate).
  cursor?: string;
  limit: number;
  sort: SiteListSort;
  // case-insensitive substring match against domain OR author_name.
  // Empty string is treated as "no search filter".
  search?: string;
  /** Only the sites the operator lists (absent = every site). */
  listing?: ListingFilter;
}

export interface SiteListResult {
  rows: SiteListRow[];
  next_cursor: string | null;
}

export interface KeyHistoryRecord {
  id: number;
  domain: string;
  public_key: string;
  valid_from: string;
  valid_until: string | null;
  transition_sig: string | null;
  created_at: string;
  updated_at: string;
}

/**
 * A key-history row as the public endpoint may see it: the five published
 * fields and nothing else. Storage selects exactly these columns, so the
 * surrogate `id` and `updated_at` cannot reach a response by a careless spread.
 */
export type WitnessedKeyRecord = Pick<KeyHistoryRecord, 'public_key' | 'valid_from' | 'valid_until' | 'transition_sig' | 'created_at'>;

export interface KeyRotatePayload {
  domain: string;
  old_key: string;
  new_key: string;
  transition_sig: string;
  timestamp: string;
}

/**
 * POST /v1/sites/branched — a destination announcing it branched from a source.
 * `handover` is the destination's own key-history entry for the branch, read
 * verbatim: the source's key signing over to the destination's under the
 * SOURCE's domain. `timestamp` and `signature` are the request's, made with
 * the destination's current key.
 */
export interface SiteBranchedPayload {
  domain: string;
  source_domain: string;
  handover: {
    old_key: string;
    new_key: string;
    timestamp: string;
    transition_sig: string;
  };
  timestamp: string;
  signature: string;
}

export interface KeyRotateSuccessResponse {
  success: true;
  message: string;
  key_id: number;
}

export interface SiteCheckResponse {
  is_registered: boolean;
  domain: string;
  registry_url?: string;
  created_at?: string;
  registration_version?: number;
  service_attestation?: string;
  attestation_key_id?: string;
}

export interface SiteRegisterSuccessResponse {
  success: true;
  message: string;
  domain: string;
  registry_url: string;
  created_at: string;
  service_attestation: string;
}

export interface SitePublicKeyResponse {
  public_key: string;
  key_id: string;
}

export interface SiteUnregisterSuccessResponse {
  success: true;
  message: string;
  domain: string;
}

// ============================================================================
// RATE LIMIT TYPES
// ============================================================================

export interface RateLimitResult {
  allowed: boolean;
  current_count: number;
  limit: number;
  retry_after_seconds?: number;
}

// ============================================================================
// STREAM EVENT TYPES
// ============================================================================

export interface StreamEvent {
  id: number;
  type: string;
  created_at: string;
  actor: string;
  /** Absent from a stream answer when it is a registration's (withoutRegistrationSignatures). */
  signature?: string;
  payload: Record<string, unknown>;
  /**
   * Three facts recorded AT INGESTION. Absent on rows
   * written before the DS recorded them: absent means "not recorded", never
   * "self". ⛔ The row is immutable; a later withdrawal never rewrites it.
   */
  signed_by?: string;
  principal?: string;
  authority?: EventAuthority;
}

/**
 * Whose authority an event was performed under.
 *
 * - `self` — the principal's own key signed it. No delegation.
 * - a grant URL — someone else signed, and a custody grant naming them was found.
 * - `none` — someone else signed, and NO grant was found. ⛔ A fact, never
 *   "unauthorised": the DS records what it saw and rules on nothing.
 * - `withdrawn` — a grant was found and has been withdrawn.
 * - `unknown` — the DS could not look. Distinct from `none`.
 */
export type EventAuthority = 'self' | 'none' | 'withdrawn' | 'unknown' | string;

export interface StreamPublishPayload {
  type: string;
  actor: string;
  payload: Record<string, unknown>;
  signature: string;
}

export interface StreamQueryResponse {
  events: StreamEvent[];
  cursor: string;
  has_more: boolean;
}

export interface StreamHealthResponse {
  status: 'ok';
  latest_cursor: string;
  oldest_cursor: string;
  event_count: number;
}

// ============================================================================
// HANDLER INPUT/OUTPUT TYPES
// ============================================================================

/** Auth context passed to handlers that support signed requests. */
export interface AuthContext {
  authenticated: boolean;
  domain: string | null;
}

/** Content query filters. */
export interface ContentQueryFilters {
  type: string;
  actor?: string;
  limit: number;
  offset: number;
  metadataFilters: Array<{ key: string; value: string }>;
  /**
   * Words every one of which must begin a word of the record's title
   * (metadata.title), case-insensitive. Posts only (CONTENT_SEARCH_TYPES).
   */
  search?: string;
  /** Only records whose actor the operator lists (absent = every actor). */
  listing?: ListingFilter;
}

/** Relationship query filters. */
export interface RelationshipQueryFilters {
  type: string;
  actor?: string;
  status?: string;
  target_url?: string;
  source_url?: string;
  /**
   * When set, a record whose status is not `granted` is returned only if this
   * domain is its actor or the host of its source or target URL. Applied in
   * the query itself, before LIMIT/OFFSET, so pages are full and a short page
   * reveals nothing about records the caller may not see.
   */
  scope_domain?: string;
  limit: number;
  offset: number;
}

/** Stream query filters. */
export interface StreamQueryFilters {
  since: string;
  limit: number;
  types?: string[];
  actors?: string[];
  targetDomain?: string;
  sourceDomain?: string;
  /** Domain involved as either target or source (OR). Mutually exclusive with targetDomain/sourceDomain. */
  involvedDomain?: string;
  /** Auth domain for denial visibility filtering. If null, denials are excluded. */
  visibleDenialsDomain?: string | null;
  /** ISO 8601 timestamp floor — only return events created at or after this time. */
  createdAfter?: string;
  /**
   * Newest first: the latest events, paged backwards. Default false: oldest
   * first from `since`, the order every sync relies on.
   */
  newestFirst?: boolean;
  /** With newestFirst, only events older than this id (the previous page's cursor). */
  before?: string;
  /** Only events whose actor the operator lists (absent = every actor). */
  listing?: ListingFilter;
}

/** Request body for POST /v1/stream/batch. */
export interface StreamBatchRequest {
  queries: StreamQueryFilters[];
}

/** Unified OR query filters — combines involved domain + followed actors in a single DB query. */
export interface StreamUnifiedFilters {
  since: string;
  limit: number;
  /** Domain involved as target_domain OR actor. */
  involvedDomain?: string;
  /** Additional actors to include via OR (followed authors). */
  actors?: string[];
  /** AND filter on event types. */
  types?: string[];
  /** Auth domain for denial visibility filtering. */
  visibleDenialsDomain?: string | null;
}

// StreamConfig has been removed — operator content decisions are now driven
// by the ds_operator_policies table via policy rules.

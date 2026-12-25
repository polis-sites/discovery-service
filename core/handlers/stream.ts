// =============================================================================
// The event stream: what a site's software reads to learn what others published
// =============================================================================
// This file is the endpoint polis's web app polls on every sync cycle. queryStream /
// queryStreamUnified read events from Postgres with cursor pagination, push
// authorization filters into the query (so visible-denial state is per-caller),
// and return events + next cursor + has_more.
//
// Where the rest of it is:
//   the poll           — polis's webapp/internal/server/sync.go: runUnifiedSync()
//   DS endpoint        — this file (queryStream / queryStreamUnified)
//   what reads events  — polis's cli-go/pkg/feed + stream packages
//
// Read more:
//   github.com/polis-sites/polis/blob/main/docs/handbook/ds-to-stream.md      (tour)
//   github.com/polis-sites/polis/blob/main/docs/ds/developer/stream-architecture.md
//   github.com/polis-sites/polis/blob/main/docs/ds/developer/api-reference.md
//   github.com/polis-sites/polis/blob/main/AGENTS.md                          (map)
// =============================================================================

/**
 * Polis Discovery Service - Stream Handlers
 *
 * Pure business logic for stream query, publish, and health.
 */

import type { StorageAdapter } from '../storage.ts';
import type { StreamEvent, AuthContext, StreamQueryFilters, StreamUnifiedFilters } from '../types.ts';
import { type Filter, isFirstPerson, isFQEventType } from '../pql.ts';
import { DEFAULT_CONFIG, type DomainRateLimits } from '../config.ts';
import {
  fetchWellKnownPolis,
  getLogCallback,
  KEY_FETCH_HINT,
  requireDomain,
  sameSignature,
  verifyEd25519Signature,
  validateStreamPublishPayload,
  buildStreamCanonicalJSON,
  validateDomainSafety,
  validateSignedRequestTimestamp,
} from '../validation.ts';
import { eventProvenance, refusedByOperator, withoutRegistrationSignatures } from '../stream.ts';

// ============================================================================
// STREAM QUERY
// ============================================================================

export interface StreamQueryResult {
  events: StreamEvent[];
  cursor: string;
  has_more: boolean;
}

export async function queryStream(
  storage: StorageAdapter,
  filters: StreamQueryFilters,
  auth: AuthContext,
): Promise<StreamQueryResult> {
  // Push denial visibility into the DB query
  const adjustedFilters = {
    ...filters,
    limit: filters.limit + 1,
    visibleDenialsDomain: auth.authenticated ? auth.domain : null,
  };
  const events = await storage.queryEvents(adjustedFilters);

  const hasMore = events.length > filters.limit;
  const page = hasMore ? events.slice(0, filters.limit) : events;

  const cursor = page.length > 0
    ? String(page[page.length - 1].id)
    : filters.since;

  return { events: withoutRegistrationSignatures(page), cursor, has_more: hasMore };
}

// ============================================================================
// STREAM BATCH QUERY
// ============================================================================

export interface StreamBatchResult {
  results: StreamQueryResult[];
}

export async function queryStreamBatch(
  storage: StorageAdapter,
  queries: StreamQueryFilters[],
  auth: AuthContext,
): Promise<StreamBatchResult> {
  // Sub-queries run sequentially rather than via Promise.all to avoid
  // pool exhaustion: with up to 5 sub-queries per batch and a 20-conn
  // pool, only 4 simultaneous batch requests would saturate every pool
  // slot, stalling every other endpoint. Sequential keeps each batch
  // request to one connection at a time, with predictable backpressure.
  // Latency cost is small in practice — the per-query cost is dominated
  // by the index scan, not request setup.
  const results: StreamQueryResult[] = [];
  for (const filters of queries) {
    results.push(await queryStream(storage, filters, auth));
  }
  return { results };
}

// ============================================================================
// STREAM UNIFIED QUERY
// ============================================================================

export async function queryStreamUnified(
  storage: StorageAdapter,
  filters: StreamUnifiedFilters,
  auth: AuthContext,
): Promise<StreamQueryResult> {
  const adjustedFilters: StreamUnifiedFilters = {
    ...filters,
    limit: filters.limit + 1,
    visibleDenialsDomain: auth.authenticated ? auth.domain : null,
  };
  const events = await storage.queryEventsUnified(adjustedFilters);

  const hasMore = events.length > filters.limit;
  const page = hasMore ? events.slice(0, filters.limit) : events;

  const cursor = page.length > 0
    ? String(page[page.length - 1].id)
    : filters.since;

  return { events: withoutRegistrationSignatures(page), cursor, has_more: hasMore };
}

// ============================================================================
// PQL → StreamQueryFilters
// ============================================================================

// Expansion of PQL view aliases to the DS stream event types they cover.
// Mirrors https://github.com/polis-sites/polis/blob/main/docs/general/reference/pql-vocabulary.json event_type_sets, and a test
// (stream.test.ts) fails when the two differ. activity = no type filter (all
// events); drafts/messages are owner-local (rejected below).
export const PQL_EVENT_TYPE_SETS: Record<string, string[]> = {
  posts: ['pub.polis.post.published', 'pub.polis.post.republished'],
  comments: ['pub.polis.comment.published', 'pub.polis.comment.republished'],
  profiles: ['pub.polis.site.registered', 'pub.polis.follow.announced'],
  activity: [],
};

export interface PQLMapError {
  error: string;
  status: number;
  code?: string;
}

export function isPQLMapError(v: unknown): v is PQLMapError {
  return typeof v === 'object' && v !== null && 'error' in v;
}

/**
 * pqlToStreamQueryFilters maps a parsed PQL Filter onto StreamQueryFilters, or
 * returns a PQLMapError. Enforces the DS scope-resolution boundary
 * (https://github.com/polis-sites/polis/blob/main/docs/general/reference/pql.md): the DS resolves only PUBLIC scopes — it rejects
 * owner-relative (first-person) scopes and owner-local types (messages/drafts).
 *
 *   from @handle  -> actors: [handle]      (authored-by)
 *   about @handle -> involvedDomain: handle (target/source involves handle)
 *   all-polis     -> no actor/involved filter
 *   me/my-*       -> 400 PQL_OWNER_RELATIVE_UNSUPPORTED
 *   @handle:network -> 400 (public follow-projection: not yet implemented)
 *   on <post>, blessed -> 400 (a site's own surface serves them)
 */
export function pqlToStreamQueryFilters(
  f: Filter,
  opts: { since: string; limit: number },
): StreamQueryFilters | PQLMapError {
  if (f.type === 'dms' || f.type === 'drafts') {
    const friendly = f.type === 'dms' ? 'messages' : 'drafts';
    return {
      error: `type "${friendly}" is owner-local and not served by the discovery service`,
      status: 400,
      code: 'PQL_OWNER_LOCAL_TYPE',
    };
  }
  // "on" (a post's replies) and "blessed" (only what the post's author
  // blessed) are served by a site's own surface, which knows its blessings.
  // The discovery service ignores modifiers, so it would answer "blessed"
  // with every comment: it refuses instead.
  if (f.relation === 'on') {
    return {
      error: "the 'on' relation (a post's comments) is served by a polis site's own /pql/, not the discovery service",
      status: 400,
      code: 'PQL_ON_UNSUPPORTED',
    };
  }
  if (f.modifier === 'blessed') {
    return {
      error: "'blessed' is served by a polis site's own /pql/, not the discovery service",
      status: 400,
      code: 'PQL_BLESSED_UNSUPPORTED',
    };
  }
  if (isFirstPerson(f.scope)) {
    return {
      error:
        'owner-relative scopes (me, my network, my mutuals) are resolved on your tenant, not the discovery service; use a public scope (all polis, @handle, about @handle)',
      status: 400,
      code: 'PQL_OWNER_RELATIVE_UNSUPPORTED',
    };
  }

  // Type → event-type set (or no filter for activity / FQ passthrough).
  let types: string[] | undefined;
  if (isFQEventType(f.type)) {
    types = [f.type];
  } else {
    const set = PQL_EVENT_TYPE_SETS[f.type];
    types = set && set.length > 0 ? set : undefined;
  }

  const base: StreamQueryFilters = { since: opts.since, limit: opts.limit, types };

  if (f.scope === 'all-polis') {
    return base;
  }
  if (f.scope.endsWith(':network')) {
    return {
      error: "scope \"@handle's network\" is not yet served by the discovery service",
      status: 400,
      code: 'PQL_NETWORK_SCOPE_UNSUPPORTED',
    };
  }
  if (f.scope.startsWith('@')) {
    const handle = f.scope.slice(1);
    if (f.relation === 'about') {
      return { ...base, involvedDomain: handle };
    }
    return { ...base, actors: [handle] };
  }
  return { error: `unsupported scope "${f.scope}"`, status: 400, code: 'PQL_BAD_SCOPE' };
}

// ============================================================================
// STREAM PUBLISH
// ============================================================================

export interface StreamPublishResult {
  success: true;
  message: string;
  event_id: number;
}

/**
 * Whether a stream event must carry the time it was signed.
 *
 * Every event is accepted once, with a time or without: the same signed event
 * sent again is refused (publishToStream). One that carries `payload.timestamp`
 * is also refused when that is more than five minutes away. `false` means an
 * event without one is still accepted, because older polis software doesn't send
 * it: the service can't tell how long ago such an event was signed. It becomes
 * `true` once older software has stopped publishing here, Go and bash CLI alike.
 */
export const STREAM_TIMESTAMP_REQUIRED = false;

/**
 * streamEventTimestamp reads the freshness field out of a stream event.
 *
 * It lives inside `payload`, on purpose. The obvious place
 * is beside it, as a sibling of `type` and `payload` — which is what every other
 * signed write on this service does. It cannot go there, and the reason is not
 * obvious until it bites:
 *
 * `VerifyAuthorSignature` (polis's cli-go/pkg/discovery/author_verify.go) re-derives the
 * signed bytes from a STORED event in order to check an author's signature. A
 * stored event carries `created_at` — this service's clock at insert — NOT the
 * string the client signed. A sibling field is verified once here and then
 * thrown away, so no consumer could ever rebuild the canonical. Every new-form
 * event would fail verification on every consumer, and FilterVerifiedEvents
 * drops a failure silently, on every sync cycle.
 *
 * `payload` is stored and returned verbatim, so a timestamp inside it survives.
 * ⛔ Do not "tidy" this up to a sibling field.
 */
export function streamEventTimestamp(payload: Record<string, unknown>): string {
  const ts = payload?.timestamp;
  return typeof ts === 'string' ? ts : '';
}

const FOLLOW_EVENTS: ReadonlySet<string> = new Set(['pub.polis.follow.announced', 'pub.polis.follow.removed']);

export async function publishToStream(
  storage: StorageAdapter,
  payload: {
    type: string;
    actor: string;
    payload: Record<string, unknown>;
    signature: string;
  },
  rateLimits: DomainRateLimits = DEFAULT_CONFIG.domainRateLimits,
): Promise<StreamPublishResult | { error: string; status: number }> {
  // Validate
  const validation = validateStreamPublishPayload(payload);
  if (!validation.valid) {
    return { error: validation.error!, status: 400 };
  }

  // Stream-publish replay protection: freshness, checked BEFORE the signature — the same order every other
  // signed write uses (content register first), so a stale replay costs no outbound key fetch
  // and no verification work.
  const eventTimestamp = streamEventTimestamp(payload.payload);
  if (eventTimestamp === '') {
    if (STREAM_TIMESTAMP_REQUIRED) {
      return {
        error: 'payload.timestamp is required (ISO 8601, within 5 minutes)',
        status: 400,
      };
    }
  } else {
    const tsError = validateSignedRequestTimestamp(eventTimestamp);
    if (tsError !== null) {
      return { error: tsError, status: 400 };
    }
  }

  const actor = requireDomain({ domain: payload.actor });
  if (actor === null) {
    return { error: 'actor must be a plain domain name such as alice.com', status: 400 };
  }

  // Verify actor is registered
  const site = await storage.getSiteByDomain(actor);
  if (!site) {
    return { error: `Domain ${actor} is not registered`, status: 403 };
  }

  // Check operator blocks
  const refusal = await refusedByOperator(storage, actor, payload.type);
  if (refusal) return refusal;

  // SSRF protection
  const actorSafety = validateDomainSafety(actor);
  if (!actorSafety.safe) {
    return { error: actorSafety.reason!, status: 400 };
  }

  // Verify signature
  let publicKey: string;
  try {
    const wkp = await fetchWellKnownPolis(
      `https://${actor}/.well-known/polis`,
    );
    publicKey = wkp.publicKey;
  } catch (err) {
    getLogCallback()?.('api', 'public_key_fetch_failed', { actor: actor, error: (err as Error).message }, 'error');
    return {
      error: `Failed to fetch public key from ${actor}. ${KEY_FETCH_HINT}`,
      status: 400,
    };
  }

  const canonical = buildStreamCanonicalJSON(payload.type, payload.payload);
  const valid = await verifyEd25519Signature(
    canonical,
    payload.signature,
    publicKey,
  );
  if (!valid) {
    return { error: 'Signature verification failed', status: 401 };
  }

  // An event is accepted once. Its signature is on the public stream, so anyone
  // can send it again and it verifies.
  const accepted = await storage.listEventSignatures(actor, payload.type, payload.payload);
  if (accepted.some((s) => sameSignature(s, payload.signature))) {
    return {
      error: eventTimestamp === ''
        ? 'This event was already published. An event with no payload.timestamp can be published only once; upgrade polis, then try again.'
        : 'This event was already published',
      status: 409,
    };
  }

  // Follows and unfollows of one site take effect in the order they were signed,
  // so one that was held up can't undo a later one.
  if (FOLLOW_EVENTS.has(payload.type) && eventTimestamp !== '' && typeof payload.payload.target_domain === 'string') {
    const last = await storage.lastFollowSignedAt(actor, payload.payload.target_domain);
    if (last !== null && Date.parse(eventTimestamp) < Date.parse(last)) {
      return { error: 'A newer follow or unfollow of this site was already published', status: 409 };
    }
  }

  // Rate limit
  const rateResult = await storage.checkRateLimit(
    actor,
    'stream-publish',
    rateLimits.streamPublish,
    3600,
  );
  if (!rateResult.allowed) {
    return {
      error: `Rate limit exceeded. Try again in ${rateResult.retry_after_seconds} seconds.`,
      status: 429,
    };
  }

  // Insert event. This path writes ds_events without emitEvent, so it must
  // record provenance itself — NewEventInput requires the fields, so
  // forgetting would not compile. The signature verified against `actor`'s key.
  const event = await storage.insertEvent({
    type: payload.type,
    actor,
    signature: payload.signature,
    payload: payload.payload,
    ...await eventProvenance(storage, payload.type, actor, actor),
  });

  if (!event) {
    return { error: 'Failed to insert event', status: 500 };
  }

  return {
    success: true,
    message: 'Event published',
    event_id: event.id,
  };
}

// ============================================================================
// STREAM HEALTH
// ============================================================================

export interface StreamHealthResult {
  status: 'ok';
  latest_cursor: string;
  oldest_cursor: string;
  event_count: number;
}

export async function getStreamHealth(
  storage: StorageAdapter,
): Promise<StreamHealthResult> {
  const health = await storage.getStreamHealth();

  return {
    status: 'ok',
    latest_cursor: health.latest_cursor,
    oldest_cursor: health.oldest_cursor,
    event_count: health.event_count,
  };
}

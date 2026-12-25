/**
 * Polis Discovery Service - Relationship Handlers
 *
 * Pure business logic for relationship update and query (blessings).
 */

import type { StorageAdapter } from '../storage.ts';
import type { AuthContext, RelationshipQueryFilters, RelationshipRecord } from '../types.ts';
import { DEFAULT_CONFIG, type DomainRateLimits } from '../config.ts';
import {
  extractDomain,
  fetchWellKnownPolis,
  KEY_FETCH_HINT,
  sameSignature,
  getLogCallback,
  verifyEd25519Signature,
  buildRelationshipCanonicalJSON,
  relationshipMarker,
  validateRelationshipUpdatePayload,
  validateDomainSafety,
  validateSignedRequestTimestamp,
  type AgentMarker,
} from '../validation.ts';
import { emitEvent, refusedByOperator } from '../stream.ts';
import { wakeDomain } from '../wake.ts';
import { createWitness, witnessSigner, WITNESS_ACTION_RELATIONSHIP, type WitnessRecord } from '../witness.ts';

// ============================================================================
// RELATIONSHIP-UPDATE
// ============================================================================

export interface RelationshipUpdateInput {
  type: string;
  source_url: string;
  target_url: string;
  action: string;
  /** ISO 8601 timestamp validated within ±5min of server clock. */
  timestamp: string;
  /**
   * The agent marker, present together when a user agent
   * made the decision, and inside the signed bytes (delegation.md §5.1).
   */
  agent?: string;
  grant?: string;
  signature: string;
}

/**
 * What the DS found about the grant a marker cites.
 *
 * ⛔ A FACT, NEVER A VERDICT. `withdrawn` means a registered withdrawal names
 * the grant; `not-found` means no active grant row with that URL and issuer
 * (common while a new grant waits to be registered); `unknown` means the rows
 * could not be read. None of them stops the relationship updating.
 */
export type GrantState = 'live' | 'withdrawn' | 'not-found' | 'unknown';

export interface RelationshipUpdateResult {
  success: true;
  message: string;
  type: string;
  source_url: string;
  target_url: string;
  status: string;
  /** Present only for a marked request. */
  grant_state?: GrantState;
  /** This DS's countersignature over the decision it verified. */
  witness?: WitnessRecord;
}

/**
 * Look up the grant a marker cites, from registration rows. Never throws.
 */
export async function agentGrantState(
  storage: StorageAdapter,
  principal: string,
  grantUrl: string,
): Promise<GrantState> {
  try {
    const row = await storage.findAgentGrant(principal, grantUrl);
    if (!row) return 'not-found';
    return row.withdrawn ? 'withdrawn' : 'live';
  } catch (error) {
    getLogCallback()?.('api', 'agent_grant_unknown', {
      principal,
      grant: grantUrl,
      error: String(error),
    }, 'error');
    return 'unknown';
  }
}

export async function updateRelationship(
  storage: StorageAdapter,
  input: RelationshipUpdateInput,
  rateLimits: DomainRateLimits = DEFAULT_CONFIG.domainRateLimits,
  dsPrivateKey?: string,
  dsKeyId?: string,
  dsPublicUrl?: string,
): Promise<RelationshipUpdateResult | { error: string; status: number }> {
  // 1. Validate payload (local, fast) — including a malformed marker
  const validation = validateRelationshipUpdatePayload(input);
  if (!validation.valid) {
    return { error: validation.error!, status: 400 };
  }
  const marker = relationshipMarker(input as unknown as Record<string, unknown>) as AgentMarker | null;

  // Validate timestamp freshness (since 2026-05-18) BEFORE the
  // signature verify. Cheap rejection of replays — the canonical
  // includes the timestamp, so a stale signature would fail verify
  // anyway, but we want the clearer error message.
  const tsError = validateSignedRequestTimestamp(input.timestamp);
  if (tsError !== null) {
    return { error: tsError, status: 400 };
  }

  // 2. Extract target domain (local, fast)
  const targetDomain = extractDomain(input.target_url);
  if (!targetDomain) {
    return { error: 'Could not extract domain from target_url', status: 400 };
  }

  // 3. SSRF protection (before HTTP fetch)
  const targetSafety = validateDomainSafety(targetDomain);
  if (!targetSafety.safe) {
    return { error: targetSafety.reason!, status: 400 };
  }

  // The target's owner is who signs, so theirs is the domain the rules are asked about.
  const refusal = await refusedByOperator(storage, targetDomain, input.type);
  if (refusal) return refusal;

  // 4. Look up existing relationship (DB read)
  const existing = await storage.getRelationship(
    input.type,
    input.source_url,
    input.target_url,
  );
  if (!existing) {
    return { error: 'Relationship not found', status: 404 };
  }

  // 5. Verify signature from target domain owner (HTTP fetch + crypto). A marked
  // request's bytes include the marker; an unmarked one's are the five fields.
  const canonical = buildRelationshipCanonicalJSON(
    input.type,
    input.source_url,
    input.target_url,
    input.action,
    input.timestamp,
    marker ?? undefined,
  );

  let publicKey: string;
  try {
    const wkp = await fetchWellKnownPolis(
      `https://${targetDomain}/.well-known/polis`,
    );
    publicKey = wkp.publicKey;
  } catch (err) {
    getLogCallback()?.('api', 'public_key_fetch_failed', { actor: targetDomain, error: (err as Error).message }, 'error');
    return {
      error: `Failed to fetch public key from ${targetDomain}. ${KEY_FETCH_HINT}`,
      status: 400,
    };
  }

  const valid = await verifyEd25519Signature(
    canonical,
    input.signature,
    publicKey,
  );
  if (!valid) {
    return { error: 'Signature verification failed', status: 401 };
  }

  // 6. Decisions take effect in the order they were signed. The signature on a
  // decision is on the public stream, so a copy of one can arrive again, and an
  // honest one can arrive late. Neither is counted against the site.
  const signedAt = new Date(input.timestamp).toISOString();
  if (existing.last_signed_at && signedAt <= existing.last_signed_at) {
    const decided = input.action === 'grant' ? 'granted' : 'denied';
    if (existing.status === decided && existing.signature && sameSignature(existing.signature, input.signature)) {
      return {
        success: true,
        message: `Relationship already ${decided}`,
        type: input.type,
        source_url: input.source_url,
        target_url: input.target_url,
        status: decided,
      };
    }
    return { error: 'A newer signed decision was already accepted. Sign the decision again to change it.', status: 409 };
  }

  // Rate limit.
  // ⛔ Counted only now, once the signature has verified: counted earlier, anyone
  // could spend the site's limit with requests it never made.
  const rateResult = await storage.checkRateLimit(
    targetDomain,
    'relationship-update',
    rateLimits.relationshipUpdate,
    3600,
  );
  if (!rateResult.allowed) {
    return {
      error: `Rate limit exceeded. Try again in ${rateResult.retry_after_seconds} seconds.`,
      status: 429,
    };
  }

  // 7. Check the grant a marker cites, and FLAG. ⛔ NEVER
  // REJECT: the post author signed this act with their own key, and whether the
  // agent honoured the author's revocation is recorded, not decided, here. The
  // agent's own software is where a withdrawn grant stops an act;
  // the DS is the witness that shows when it did not.
  const grantState = marker ? await agentGrantState(storage, targetDomain, marker.grant) : undefined;

  // Map action to status
  const newStatus = input.action === 'grant' ? 'granted' : 'denied';

  // Update relationship (with TOCTOU guard: only update if status unchanged since read)
  const updated = await storage.updateRelationshipStatus(
    input.type,
    input.source_url,
    input.target_url,
    newStatus,
    input.signature,
    signedAt,
    existing.status ?? undefined,
  );

  if (!updated) {
    return { error: 'Relationship status changed concurrently, please retry', status: 409 };
  }

  const sourceDomain = extractDomain(input.source_url) || '';
  const markerFacts = marker
    ? { agent: marker.agent, grant: marker.grant, grant_state: grantState }
    : {};

  if (marker && grantState === 'withdrawn') {
    getLogCallback()?.('security', 'agent_grant_withdrawn', {
      principal: targetDomain,
      ...markerFacts,
      source_url: input.source_url,
      target_url: input.target_url,
      decision: input.action,
      detail: 'a marked act cites a grant its principal has withdrawn — accepted and recorded, not rejected',
    }, 'error');
  } else if (marker && grantState === 'not-found') {
    getLogCallback()?.('api', 'agent_grant_not_found', {
      principal: targetDomain,
      ...markerFacts,
      source_url: input.source_url,
      target_url: input.target_url,
      decision: input.action,
    }, 'warning');
  }

  // Countersign what was just verified, as content
  // registration does. Evidence, never a gate: a DS that cannot witness still
  // records the decision.
  const signer = witnessSigner(dsPrivateKey, dsKeyId, dsPublicUrl);
  const witness = signer
    ? await createWitness({
        action: WITNESS_ACTION_RELATIONSHIP,
        type: input.type,
        source_url: input.source_url,
        target_url: input.target_url,
        decision: input.action,
        timestamp: input.timestamp,
        actor: targetDomain,
        public_key: publicKey,
        agent: marker?.agent,
        grant: marker?.grant,
        grant_state: grantState,
      }, signer, new Date())
    : null;

  // Emit stream event
  const eventType =
    input.action === 'grant'
      ? 'pub.polis.comment.blessing.granted'
      : 'pub.polis.comment.blessing.denied';

  // Actor is the target (post author who grants/denies), not the source (comment author)
  // The signature was verified against the target domain's key above — self,
  // whether or not an agent made the decision (an agent signs with the user's key).
  await emitEvent(storage, eventType, targetDomain, targetDomain, input.signature, {
    source_url: input.source_url,
    target_url: input.target_url,
    action: input.action,
    target_domain: targetDomain,
    source_domain: sourceDomain,
    ...markerFacts,
    ...(witness && { witness }),
  });

  // Wake comment author so they learn about the blessing decision
  if (sourceDomain && sourceDomain !== targetDomain) {
    wakeDomain(sourceDomain);
  }

  return {
    success: true,
    message: `Relationship ${newStatus}`,
    type: input.type,
    source_url: input.source_url,
    target_url: input.target_url,
    status: newStatus,
    ...(grantState && { grant_state: grantState }),
    ...(witness && { witness }),
  };
}

// ============================================================================
// RELATIONSHIP-QUERY
// ============================================================================

/**
 * Whether `domain` may see `record`. A granted relationship is public; any
 * other status (pending, denied, none) belongs to its parties only: the actor
 * and the hosts of the source and target URLs.
 *
 * This is the reference statement of the rule `RelationshipQueryFilters.scope_domain`
 * asks storage to apply. Postgres applies it in SQL (postgres-storage.ts), so
 * the two must agree; both are tested against the same cases.
 */
export function relationshipVisibleTo(record: RelationshipRecord, domain: string): boolean {
  if (record.status === 'granted') return true;
  return record.actor === domain ||
    extractDomain(record.source_url) === domain ||
    extractDomain(record.target_url) === domain;
}

export interface RelationshipQueryResult {
  count: number;
  records: RelationshipRecord[];
}

export async function queryRelationships(
  storage: StorageAdapter,
  filters: RelationshipQueryFilters,
  auth: AuthContext,
): Promise<RelationshipQueryResult | { error: string; status: number }> {
  // Access control. Only a granted relationship is public; every other status
  // belongs to its parties (relationshipVisibleTo). This holds whatever `status`
  // says, including when it is omitted, and for every relationship type.
  if (!auth.authenticated || !auth.domain) {
    if (filters.status && filters.status !== 'granted') {
      return {
        error: `Querying ${filters.status} relationships requires authentication`,
        status: 401,
      };
    }
    // Default to granted when no status filter provided
    filters.status = 'granted';
  } else {
    // Scoped in storage, before LIMIT/OFFSET: a filter applied to the page
    // afterwards returns short pages, and a short page leaks that hidden
    // records exist.
    filters.scope_domain = auth.domain;
  }

  const records = await storage.queryRelationships(filters);

  return {
    count: records.length,
    records,
  };
}

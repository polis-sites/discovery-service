/**
 * Polis Discovery Service - Content Registration Handlers
 *
 * Pure business logic for content register, unregister, check, and query.
 * A polis.comment registration also records its blessing request, always
 * pending: the post author's own software decides it.
 */

import type { ContentRegistrationState, StorageAdapter } from '../storage.ts';
import type {
  ContentRecord,
  ContentRegisterPayload,
  AuthContext,
  ContentQueryFilters,
} from '../types.ts';
import { DEFAULT_CONFIG, type DomainQuotas, type DomainRateLimits } from '../config.ts';
import {
  normalizeUrlToMd,
  normalizeUrl,
  extractDomain,
  fetchWellKnownPolis,
  verifyEd25519Signature,
  getContentValidator,
  agentMarker,
  type AgentMarker,
  buildContentUnregisterCanonicalJSON,
  contentRegisterCanonical,
  sameSignature,
  validateContentRegisterPayload,
  validateContentUnregisterPayload,
  validateDomainSafety,
  validateSignedRequestTimestamp,
  getLogCallback,
} from '../validation.ts';
import { emitEvent, refusedByOperator } from '../stream.ts';
import { agentGrantState } from './relationships.ts';
import { wakeDomain } from '../wake.ts';
import {
  createWitness,
  witnessSigner,
  WITNESS_ACTION_CONTENT,
  type WitnessRecord,
  type WitnessSigner,
} from '../witness.ts';

// ============================================================================
// URL NORMALIZATION HELPERS
// ============================================================================

/** Known URL fields in content metadata that may contain backslashes from Windows clients. */
const METADATA_URL_FIELDS = ['in_reply_to', 'root_post', 'target', 'target_url', 'comment_url', 'source_url'];

/**
 * Normalize all known URL fields in metadata using normalizeUrl().
 * Mutates the metadata object in place for efficiency.
 */
function normalizeMetadataUrls(metadata: Record<string, unknown> | undefined): void {
  if (!metadata) return;
  for (const field of METADATA_URL_FIELDS) {
    if (typeof metadata[field] === 'string') {
      metadata[field] = normalizeUrl(metadata[field] as string);
    }
  }
}

/**
 * commentBeseechRequested reports whether registering a comment should ALSO
 * request a blessing. The default (signed metadata.beseech absent) and an
 * explicit `true` both request one; only an explicit `metadata.beseech === false`
 * declines it (publish-only — register content, emit just comment.published).
 * This decouples comment content-registration from the blessing request without
 * breaking existing clients, which omit the flag.
 */
export function commentBeseechRequested(
  metadata: Record<string, unknown> | undefined,
): boolean {
  return metadata?.beseech !== false;
}

/**
 * commentUnpublishTargetDomain returns the POST author's domain a
 * comment.unpublished event must route to. The comment author is the event actor,
 * but the post author (derived from the comment's in_reply_to) is who blessed and
 * displays the comment — they must receive the withdrawal so their blessed-comment
 * cache evicts. The unified stream filter matches on payload.target_domain, so
 * without this the event is dropped for the post author and the withdrawn comment
 * renders forever.
 */
export function commentUnpublishTargetDomain(
  metadata: Record<string, unknown> | undefined,
): string {
  return extractDomain((metadata?.in_reply_to as string) || '') || '';
}

// ============================================================================
// CONTENT-REGISTER
// ============================================================================

/**
 * delegation.md §7 — a user agent's marker on a content
 * request. The marker is inside the signed bytes; here the DS checks the grant
 * it cites against the acting site's registrations and RECORDS what it found,
 * on the event and in the answer. ⛔ NEVER REJECTED on grant_state: the site
 * signed the act with its own key, and whether its agent honoured a withdrawal
 * is the DS's to show, not to decide (as for a blessing decision). Returns the
 * facts to spread into the event, empty for an unmarked request.
 */
async function markerFacts(
  storage: StorageAdapter,
  principal: string,
  marker: AgentMarker | null,
  context: Record<string, unknown>,
): Promise<Record<string, string>> {
  if (!marker) return {};
  const grantState = await agentGrantState(storage, principal, marker.grant);
  const facts = { agent: marker.agent, grant: marker.grant, grant_state: grantState };
  if (grantState === 'withdrawn') {
    getLogCallback()?.('security', 'agent_grant_withdrawn', {
      principal,
      ...facts,
      ...context,
      detail: 'a marked act cites a grant its principal has withdrawn — accepted and recorded, not rejected',
    }, 'error');
  } else if (grantState === 'not-found') {
    getLogCallback()?.('api', 'agent_grant_not_found', { principal, ...facts, ...context }, 'warning');
  }
  return facts;
}

/**
 * When a registration was signed, or null for one that does not say. The
 * current form carries `timestamp`. In the older form a post still says so:
 * every client stamps metadata.last_updated_at as it signs. A comment's
 * metadata.timestamp is when it was written, which can be long before.
 */
function registrationSignedAt(payload: ContentRegisterPayload): string | null {
  if (payload.timestamp) return payload.timestamp;
  if (payload.type === 'pub.polis.post') return payload.metadata?.last_updated_at as string;
  return null;
}

const SUPERSEDED = {
  error: 'A newer signed request for this address was already accepted. Sign the registration again to replace it.',
  status: 409,
} as const;

const TIMESTAMP_NEEDED = {
  error: 'This registration carries no signed timestamp, and it would undo something its author did later (a removal, or a newer version). Upgrade polis, then try again.',
  status: 409,
} as const;

/**
 * Whether a verified registration is older than what its author did since.
 *
 * A registration's signature is not a secret: whoever holds one can send it
 * again. With a signed time, it must be later than the last request accepted
 * for the address. Without one the DS cannot tell a replay from an old client's
 * own second request (Ed25519 makes the two byte-identical), so it refuses
 * both when accepting would bring back something removed, or put back a
 * registration that a later one replaced.
 */
async function supersededRegistration(
  storage: StorageAdapter,
  actor: string,
  url: string,
  signature: string,
  signedAt: string | null,
  held: ContentRegistrationState | null,
): Promise<typeof SUPERSEDED | typeof TIMESTAMP_NEEDED | null> {
  if (signedAt !== null) {
    const newer = held?.last_signed_at != null && Date.parse(signedAt) <= Date.parse(held.last_signed_at);
    return newer ? SUPERSEDED : null;
  }
  if (held && held.status !== 'active') return TIMESTAMP_NEEDED;
  const accepted = await storage.listRegistrationSignatures(actor, url);
  return accepted.some((s) => sameSignature(s, signature)) ? TIMESTAMP_NEEDED : null;
}

export interface ContentRegisterResult {
  success: true;
  message: string;
  type: string;
  url: string;
  status: 'created' | 'updated';
  relationship_status?: string;
  /** Present only for a marked request. */
  grant_state?: string;
  /**
   * This DS's countersignature over what it just verified.
   * Absent when the DS was not configured to witness — and absence is never a
   * failure, for the DS or for anyone reading the artifact later.
   */
  witness?: WitnessRecord;
}

export async function registerContent(
  storage: StorageAdapter,
  payload: ContentRegisterPayload,
  rateLimits: DomainRateLimits = DEFAULT_CONFIG.domainRateLimits,
  dsPrivateKey?: string,
  dsKeyId?: string,
  dsPublicUrl?: string,
  quotas: DomainQuotas = DEFAULT_CONFIG.domainQuotas,
): Promise<ContentRegisterResult | { error: string; status: number; code?: string; retry_after_seconds?: number }> {
  // Validate payload
  const validation = validateContentRegisterPayload(payload);
  if (!validation.valid) {
    return { error: validation.error!, status: 400 };
  }

  // Freshness, before any lookup or outbound key fetch.
  const signedTime = registrationSignedAt(payload);
  if (signedTime !== null) {
    const tsError = validateSignedRequestTimestamp(signedTime);
    if (tsError !== null) {
      return { error: tsError, status: 400 };
    }
  }
  const signedAt = signedTime === null ? null : new Date(signedTime).toISOString();

  // Normalize URL (backslash→slash + .html→.md)
  const url = normalizeUrl(payload.url);
  const type = payload.type;

  // Normalize all metadata URL fields at the ingestion boundary
  if (payload.metadata) {
    normalizeMetadataUrls(payload.metadata as Record<string, unknown>);
  }

  // Extract actor domain
  const validator = getContentValidator(type)!;
  const actor = validator.extractActor(payload);
  if (!actor) {
    return { error: 'Could not extract actor domain from URL', status: 400 };
  }

  // SSRF protection on actor domain
  const actorSafety = validateDomainSafety(actor);
  if (!actorSafety.safe) {
    return { error: actorSafety.reason!, status: 400 };
  }

  const refusal = await refusedByOperator(storage, actor, type);
  if (refusal) return refusal;

  // Check actor is registered
  const actorSite = await storage.getSiteByDomain(actor);
  if (!actorSite) {
    return { error: `Domain ${actor} is not registered`, status: 403 };
  }

  // For comments, check target domain is also registered
  let targetDomain: string | null = null;
  if (type === 'pub.polis.comment') {
    const inReplyTo = payload.metadata?.in_reply_to as string;
    if (inReplyTo) {
      targetDomain = extractDomain(inReplyTo);
      if (targetDomain) {
        // SSRF protection on target domain
        const targetSafety = validateDomainSafety(targetDomain);
        if (!targetSafety.safe) {
          return { error: targetSafety.reason!, status: 400 };
        }
        const targetSite = await storage.getSiteByDomain(targetDomain);
        if (!targetSite) {
          return {
            error: `Target domain ${targetDomain} is not registered`,
            status: 403,
          };
        }
      }
    }
  }

  // Fetch public key and verify signature
  let publicKey: string;
  try {
    const wellKnownUrl = `https://${actor}/.well-known/polis`;
    const wkp = await fetchWellKnownPolis(wellKnownUrl);
    publicKey = wkp.publicKey;
  } catch (err) {
    const log = getLogCallback();
    if (log) log('api', 'public_key_fetch_failed', { actor, error: (err as Error).message }, 'error');
    return {
      error: 'Failed to fetch public key for signature verification',
      status: 400,
    };
  }

  // A marked request's bytes carry the marker after the type's own fields.
  const marker = agentMarker(payload as unknown as Record<string, unknown>) as AgentMarker | null;
  const canonicalPayload = contentRegisterCanonical(validator.buildCanonicalPayload(payload), marker, payload.timestamp);
  const canonical = JSON.stringify(canonicalPayload);
  const valid = await verifyEd25519Signature(canonical, payload.signature, publicKey);
  if (!valid) {
    return { error: 'Signature verification failed', status: 401 };
  }

  // Everything from here to the rate limit is decided before anything is
  // counted, so a replay cannot spend the site's limit.
  const signer = witnessSigner(dsPrivateKey, dsKeyId, dsPublicUrl);
  const artifactHash = payload.metadata?.artifact_hash;
  const observation = {
    action: WITNESS_ACTION_CONTENT,
    type,
    url,
    version: payload.version,
    author: payload.author,
    actor,
    public_key: publicKey,
    artifact_hash: typeof artifactHash === 'string' ? artifactHash : undefined,
  };
  const held = await storage.getContentRegistrationState(type, url);

  // The very request that made the current row, sent again: a client whose
  // answer was lost, or a stranger. It is a success that changes nothing.
  if (held && held.status === 'active' && sameSignature(held.signature, payload.signature)) {
    return await repeatedRegistration(storage, payload, url, actor, targetDomain, marker, held, signer, observation);
  }

  const superseded = await supersededRegistration(storage, actor, url, payload.signature, signedAt, held);
  if (superseded) return superseded;

  // Rate limit
  const rateResult = await storage.checkRateLimit(actor, 'content-register', rateLimits.contentRegister, 3600);
  if (!rateResult.allowed) {
    return {
      error: `Rate limit exceeded. Try again in ${rateResult.retry_after_seconds} seconds.`,
      status: 429,
      code: 'RATE_LIMIT_EXCEEDED',
      retry_after_seconds: rateResult.retry_after_seconds,
    };
  }

  // Get current key_id for the actor's domain
  const currentKey = await storage.getCurrentKey(actor);
  if (!currentKey) {
    return { error: `No key history found for domain ${actor}. Re-register the site.`, status: 500 };
  }

  // Check if already exists
  const existing = await storage.getContentByTypeAndUrl(type, url);
  const isUpdate = !!existing;

  // A post its author moved to a new address: the registration's signed
  // metadata names the old one. When the same actor holds a post there, this
  // is that post moved, not a new one: its event is a republish and names the
  // old address, so a follower may update its link (never forced). The old row
  // stays (durability: nothing is evicted without a signed revocation). The
  // quota still applies, since a move adds a row.
  const movedFrom = !existing && type === 'pub.polis.post'
    ? await movedPost(storage, type, url, actor, payload.metadata?.previous_url)
    : undefined;

  // The per-domain quota. The rate limit above bounds how FAST
  // a domain writes; this bounds how MUCH it can add. Only a NEW row is counted:
  // re-registering a URL the DS already holds adds nothing, so a site's own
  // republishes and repair sweeps never spend quota. ⛔ Over quota is REFUSED
  // with a reason and a retry-after — never accepted and dropped — and nothing
  // already stored is deleted to make room. The refusal is logged so the
  // OPERATOR sees it too: a domain at its quota is a bug or an attack.
  if (!isUpdate) {
    const quota = await storage.checkContentQuota(actor, quotas.contentRows, quotas.contentWindowDays);
    if (!quota.allowed) {
      const log = getLogCallback();
      if (log) {
        log('rate_limit', 'content_quota_exceeded', {
          actor,
          type,
          url,
          current_count: quota.current_count,
          limit: quota.limit,
          window_days: quotas.contentWindowDays,
          retry_after_seconds: quota.retry_after_seconds,
        }, 'error');
      }
      return {
        error: `Content quota exceeded: ${actor} has registered ${quota.current_count} new items in the last ${quotas.contentWindowDays} days (limit ${quota.limit}). Updates to content already registered are not affected. Try again in ${quota.retry_after_seconds} seconds.`,
        status: 429,
        code: 'QUOTA_EXCEEDED',
        retry_after_seconds: quota.retry_after_seconds,
      };
    }
  }

  // Countersign what was just verified. Only AFTER the
  // author's signature verified: the witness's second fact is "the signature
  // verified against the key the domain published then", and it is never made
  // about anything else.
  //
  // `artifact_hash`, when the client sends it, is a hash of the whole SIGNED
  // artifact (frontmatter + body). It is inside `metadata`, so the author's
  // registration signature already covers it; lifting it into the witness is
  // what makes the witness bind the whole artifact rather than only `version`,
  // which for posts and comments hashes the body alone.
  const witness = signer ? await createWitness(observation, signer, new Date()) : null;

  // Upsert content. ⚠️ (type, url) is UNIQUE, so a re-registration overwrites
  // the stored countersignature: this DS can only ever re-issue the CURRENT
  // version's witness. A superseded version's witness survives only in the copy
  // the site published — which is why a site's witness set is merged, never
  // replaced.
  const stored = await storage.upsertContent({
    type,
    url,
    version: payload.version,
    actor,
    author: payload.author,
    signature: payload.signature,
    signature_verified: true,
    key_id: currentKey.id,
    metadata: payload.metadata || {},
    service_attestation: witness?.signature ?? null,
    attestation_key_id: witness?.ds_key_id ?? null,
    attested_at: witness?.witnessed_at ?? null,
    signed_at: signedAt,
  });
  // Another request for this address was accepted between the check and here.
  if (!stored) return signedAt === null ? TIMESTAMP_NEEDED : SUPERSEDED;

  const marked = await markerFacts(storage, actor, marker, { type, url });

  let relationshipStatus: string | undefined;

  // Comment-specific: record the blessing request (always pending — the DS
  // decides nothing for the post author). Skipped only when the
  // author EXPLICITLY declines to beseech via the signed metadata flag
  // (metadata.beseech === false) — registering the comment as content then no
  // longer requests a blessing (emits just comment.published). Absent or true
  // keeps the default behavior (publish + beseech together), so existing
  // clients are unaffected.
  if (type === 'pub.polis.comment' && commentBeseechRequested(payload.metadata as Record<string, unknown> | undefined)) {
    relationshipStatus = await handleCommentBlessing(
      storage,
      payload,
      url,
      actor,
      targetDomain,
      marked,
    );
  }

  // Emit stream event
  if (type === 'pub.polis.post') {
    const eventType = isUpdate || movedFrom
      ? 'pub.polis.post.republished'
      : 'pub.polis.post.published';
    await emitEvent(storage, eventType, actor, actor, payload.signature, {
      url,
      version: payload.version,
      title: payload.metadata?.title,
      ...(movedFrom ? { previous_url: movedFrom } : {}),
      ...marked,
    });
  } else if (type === 'pub.polis.comment') {
    const eventType = isUpdate
      ? 'pub.polis.comment.republished'
      : 'pub.polis.comment.published';
    await emitEvent(storage, eventType, actor, actor, payload.signature, {
      url,
      version: payload.version,
      in_reply_to: payload.metadata?.in_reply_to,
      root_post: payload.metadata?.root_post,
      target_domain: targetDomain || extractDomain(payload.metadata?.in_reply_to as string) || '',
      source_domain: actor,
      ...marked,
    });
  } else if (type === 'pub.polis.tag') {
    await emitEvent(storage, 'pub.polis.tag.applied', actor, actor, payload.signature, {
      url,
      tag: payload.metadata?.tag,
      target: payload.metadata?.target,
      ...marked,
    });
  } else if (type === 'pub.polis.attestation') {
    // One event whether or not the row already existed. An attestation is a
    // claim event: it is asserted once, at a moment, and is never edited. A
    // re-registration of the same URL is a replay of the same claim, not a
    // second claim, so there is no `.reissued` to emit — the version hash on
    // the row already says whether the bytes moved.
    //
    // A WITHDRAWAL is itself an attestation, so it arrives here like any other
    // and is stored like any other — it retracts by existing, never by removing
    // the row it names. Only the event name differs, so a consumer can act on a
    // retraction without parsing predicates it may not know.
    //
    // ⚠️ RECOGNISING a predicate is not VALIDATING one. Nothing is rejected for
    // being unrecognised: an unknown predicate still registers and still emits
    // `.issued`. Routing on a name we know is allowed; refusing a name we do
    // not is what would break third-party extension.
    const isWithdrawal =
      payload.metadata?.predicate === 'pub.polis.attestation.withdrawal';
    await emitEvent(
      storage,
      isWithdrawal
        ? 'pub.polis.attestation.withdrawn'
        : 'pub.polis.attestation.issued',
      actor,
      actor,
      payload.signature,
      {
        url,
        version: payload.version,
        predicate: payload.metadata?.predicate,
        subject: payload.metadata?.subject,
        subject_type: payload.metadata?.subject_type,
        ...marked,
      },
    );
  }

  // Wake the post author so their own software picks up the request and decides
  // it (wake plus pull — the DS never asks for a decision)
  if (type === 'pub.polis.comment') {
    const commentTargetDomain = targetDomain || extractDomain(payload.metadata?.in_reply_to as string) || '';
    if (commentTargetDomain && commentTargetDomain !== actor) {
      wakeDomain(commentTargetDomain);
    }
  }

  return {
    success: true,
    message: isUpdate || movedFrom ? 'Content updated' : 'Content registered',
    type,
    url,
    status: isUpdate || movedFrom ? 'updated' : 'created',
    relationship_status: relationshipStatus,
    ...(marked.grant_state && { grant_state: marked.grant_state }),
    ...(witness && { witness }),
  };
}

/**
 * The answer to a registration identical to the one the row holds. Nothing is
 * written, emitted, counted or woken, with one exception: a comment whose
 * blessing request was never recorded gets it now, which is what a repair
 * sweep re-registers a comment for.
 */
async function repeatedRegistration(
  storage: StorageAdapter,
  payload: ContentRegisterPayload,
  url: string,
  actor: string,
  targetDomain: string | null,
  marker: AgentMarker | null,
  held: ContentRegistrationState,
  signer: WitnessSigner | null,
  observation: Record<string, string | undefined>,
): Promise<ContentRegisterResult> {
  const marked = marker
    ? { agent: marker.agent, grant: marker.grant, grant_state: await agentGrantState(storage, actor, marker.grant) }
    : undefined;
  let relationshipStatus: string | undefined;
  if (payload.type === 'pub.polis.comment' && commentBeseechRequested(payload.metadata)) {
    const rel = await storage.getRelationship('pub.polis.comment.blessing', url, payload.metadata?.in_reply_to as string);
    relationshipStatus = rel?.status ??
      await handleCommentBlessing(storage, payload, url, actor, targetDomain, marked);
  }

  // The countersignature already made for this registration, or a new one when
  // the row has none. Either is about bytes that verified a moment ago.
  let witness: WitnessRecord | undefined;
  if (signer && held.service_attestation && held.attestation_key_id && held.attested_at) {
    witness = {
      ...Object.fromEntries(Object.entries(observation).filter(([, v]) => v)) as Record<string, string>,
      ds: signer.dsPublicUrl,
      ds_key_id: held.attestation_key_id,
      witnessed_at: held.attested_at,
      signature: held.service_attestation,
    };
  } else if (signer) {
    witness = await createWitness(observation, signer, new Date());
  }

  return {
    success: true,
    message: 'Content already registered',
    type: payload.type,
    url,
    status: 'updated',
    relationship_status: relationshipStatus,
    ...(marked && { grant_state: marked.grant_state }),
    ...(witness && { witness }),
  };
}

/**
 * Record a comment's blessing request. Returns the relationship's status.
 *
 * ⛔ ENFORCE, NEVER ACT FOR. This handler used to evaluate
 * the post author's `bless`/`review` rules and, on a match, grant the blessing
 * and sign that decision with the DS's own key. The DS no longer decides
 * anything for a user: a new request is ALWAYS pending and ALWAYS emits
 * `blessing.requested`. The post author's own site decides (the author, or
 * an agent under the author's grant), signs with the author's key, and tells the DS through
 * POST /v1/relationships. The wake after registration is how it learns.
 *
 * Two answers are reports, not decisions: a re-registration returns an earlier
 * `denied` or `granted` unchanged — an act the post author already signed.
 *
 * ⚠️ Rows and events written before this rule still carry the DS's autobless
 * attestation (`auto_blessed`, `ds_attestation`). Nothing new produces one, and
 * their verifier stays so they keep verifying.
 */
async function handleCommentBlessing(
  storage: StorageAdapter,
  payload: ContentRegisterPayload,
  commentUrl: string,
  commentAuthorDomain: string,
  targetDomain: string | null,
  marked: Record<string, string> = {},
): Promise<string> {
  const rootPost = payload.metadata?.root_post as string;
  const inReplyTo = payload.metadata?.in_reply_to as string;
  const postAuthorDomain = targetDomain || extractDomain(inReplyTo) || '';

  const existingRel = await storage.getRelationship(
    'pub.polis.comment.blessing',
    commentUrl,
    inReplyTo,
  );
  if (existingRel?.status === 'denied' || existingRel?.status === 'granted') {
    return existingRel.status;
  }

  const stored = await storage.upsertRelationship({
    type: 'pub.polis.comment.blessing',
    source_url: commentUrl,
    target_url: inReplyTo,
    actor: commentAuthorDomain,
    status: 'pending',
    signature: null,
    metadata: {
      root_post: rootPost,
      comment_version: payload.version,
      author: commentAuthorDomain,
    },
  });
  // The post's author decided between the read above and this write.
  if (stored?.status === 'denied' || stored?.status === 'granted') return stored.status;

  await emitEvent(storage, 'pub.polis.comment.blessing.requested', commentAuthorDomain, commentAuthorDomain, payload.signature, {
    comment_url: commentUrl,
    in_reply_to: inReplyTo,
    root_post: rootPost,
    target_domain: postAuthorDomain,
    source_domain: commentAuthorDomain,
    ...marked,
  });

  return 'pending';
}

// ============================================================================
// CONTENT-UNREGISTER
// ============================================================================

export async function unregisterContent(
  storage: StorageAdapter,
  payload: { type: string; url: string; timestamp: string; signature: string; agent?: string; grant?: string },
  rateLimits: DomainRateLimits = DEFAULT_CONFIG.domainRateLimits,
): Promise<{ success: true; message: string; grant_state?: string } | { error: string; status: number }> {
  const validation = validateContentUnregisterPayload(payload);
  if (!validation.valid) {
    return { error: validation.error!, status: 400 };
  }

  // Freshness check before sig verify (2026-05-18).
  const tsError = validateSignedRequestTimestamp(payload.timestamp);
  if (tsError !== null) {
    return { error: tsError, status: 400 };
  }

  // Unregister is restricted to tags only. Posts and comments must use /v1/content/unpublish.
  if (payload.type !== 'pub.polis.tag') {
    return { error: 'Content unregister is only available for tags. Use /v1/content/unpublish for posts and comments.', status: 400 };
  }

  const url = normalizeUrlToMd(payload.url);
  const type = payload.type;
  const actor = extractDomain(url);
  if (!actor) {
    return { error: 'Could not extract domain from URL', status: 400 };
  }

  // Check exists
  const existing = await storage.getContentByTypeAndUrl(type, url);
  if (!existing) {
    return { error: 'Content not found', status: 404 };
  }

  // SSRF protection
  const actorSafety = validateDomainSafety(actor);
  if (!actorSafety.safe) {
    return { error: actorSafety.reason!, status: 400 };
  }

  // Verify signature
  const marker = agentMarker(payload as unknown as Record<string, unknown>) as AgentMarker | null;
  const canonical = buildContentUnregisterCanonicalJSON(type, url, payload.timestamp, marker ?? undefined);
  let publicKey: string;
  try {
    const wkp = await fetchWellKnownPolis(`https://${actor}/.well-known/polis`);
    publicKey = wkp.publicKey;
  } catch (err) {
    const log = getLogCallback();
    if (log) log('api', 'public_key_fetch_failed', { actor, error: (err as Error).message }, 'error');
    return { error: 'Failed to fetch public key for signature verification', status: 400 };
  }

  const valid = await verifyEd25519Signature(canonical, payload.signature, publicKey);
  if (!valid) {
    return { error: 'Signature verification failed', status: 401 };
  }

  // A request signed before the last one accepted changes nothing and is not
  // counted: its signature is on the public stream, so anyone can send it again.
  const held = await storage.getContentRegistrationState(type, url);
  const later = held?.last_signed_at ? Date.parse(payload.timestamp) - Date.parse(held.last_signed_at) : 1;
  if (held?.status !== 'active' && later <= 0) return { success: true, message: 'Content already unregistered' };
  if (later < 0) return SUPERSEDED;

  // Rate limit.
  // ⛔ Counted only now, once the signature has verified: counted earlier, anyone
  // could spend the site's limit with requests it never made.
  const rateResult = await storage.checkRateLimit(actor, 'content-unregister', rateLimits.contentUnregister, 3600);
  if (!rateResult.allowed) {
    return {
      error: `Rate limit exceeded. Try again in ${rateResult.retry_after_seconds} seconds.`,
      status: 429,
    };
  }

  // Soft-delete content (relationships stay untouched as historical records)
  if (!await storage.softDeleteContent(type, url, new Date(payload.timestamp).toISOString())) return SUPERSEDED;
  const marked = await markerFacts(storage, actor, marker, { type, url });

  // Emit stream event (tags only now)
  await emitEvent(storage, 'pub.polis.tag.removed', actor, actor, payload.signature, {
    url,
    tag: existing.metadata?.tag,
    target: existing.metadata?.target,
    ...marked,
  });

  const logCb = getLogCallback();
  if (logCb) {
    logCb('api', 'content_removed', { type, url, actor }, 'success');
  }

  return { success: true, message: 'Content unregistered', ...(marked.grant_state && { grant_state: marked.grant_state }) };
}

// ============================================================================
// CONTENT-UNPUBLISH
// ============================================================================

export interface ContentUnpublishResult {
  success: true;
  message: string;
  type: string;
  url: string;
  orphaned_blessings?: number;
  denied_blessings?: number;
  /** Present only for a marked request. */
  grant_state?: string;
}

/**
 * Unpublish content (clean break retraction).
 *
 * Sets content status to 'unpublished'. For posts, cascades blessing changes:
 * blessed comments become 'orphaned', pending comments become 'denied'.
 * For comments, resets the comment's own blessing to 'pending'.
 *
 * Unpublish is a clean break — any future republish is treated as a fresh
 * publication. Orphaned blessings are NOT restored on republish.
 */
export async function unpublishContent(
  storage: StorageAdapter,
  payload: { type: string; url: string; timestamp: string; signature: string; agent?: string; grant?: string },
  rateLimits: DomainRateLimits = DEFAULT_CONFIG.domainRateLimits,
): Promise<ContentUnpublishResult | { error: string; status: number }> {
  // Validate payload (same shape as unregister)
  const validation = validateContentUnregisterPayload(payload);
  if (!validation.valid) {
    return { error: validation.error!, status: 400 };
  }

  // Freshness check before sig verify (2026-05-18).
  const tsError = validateSignedRequestTimestamp(payload.timestamp);
  if (tsError !== null) {
    return { error: tsError, status: 400 };
  }

  const url = normalizeUrlToMd(payload.url);
  const type = payload.type;
  const actor = extractDomain(url);
  if (!actor) {
    return { error: 'Could not extract domain from URL', status: 400 };
  }

  // Only posts and comments can be unpublished
  if (type !== 'pub.polis.post' && type !== 'pub.polis.comment') {
    return { error: 'Only posts and comments can be unpublished. Use /v1/content/unregister for tags.', status: 400 };
  }

  // Check exists and is currently active
  const existing = await storage.getContentByTypeAndUrl(type, url);
  if (!existing) {
    return { error: 'Content not found', status: 404 };
  }
  if (existing.status !== 'active') {
    return { error: `Content is already ${existing.status}`, status: 409 };
  }

  // SSRF protection
  const actorSafety = validateDomainSafety(actor);
  if (!actorSafety.safe) {
    return { error: actorSafety.reason!, status: 400 };
  }

  // Verify signature (same canonical JSON as unregister: { type, url, timestamp })
  const marker = agentMarker(payload as unknown as Record<string, unknown>) as AgentMarker | null;
  const canonical = buildContentUnregisterCanonicalJSON(type, url, payload.timestamp, marker ?? undefined);
  let publicKey: string;
  try {
    const wkp = await fetchWellKnownPolis(`https://${actor}/.well-known/polis`);
    publicKey = wkp.publicKey;
  } catch (err) {
    const log = getLogCallback();
    if (log) log('api', 'public_key_fetch_failed', { actor, error: (err as Error).message }, 'error');
    return { error: 'Failed to fetch public key for signature verification', status: 400 };
  }

  const valid = await verifyEd25519Signature(canonical, payload.signature, publicKey);
  if (!valid) {
    return { error: 'Signature verification failed', status: 401 };
  }

  // Rate limit.
  // ⛔ Counted only now, once the signature has verified: counted earlier, anyone
  // could spend the site's limit with requests it never made.
  const rateResult = await storage.checkRateLimit(actor, 'content-unpublish', rateLimits.contentUnpublish, 3600);
  if (!rateResult.allowed) {
    return {
      error: `Rate limit exceeded. Try again in ${rateResult.retry_after_seconds} seconds.`,
      status: 429,
    };
  }

  // Set content status to 'unpublished'
  if (!await storage.unpublishContent(type, url, new Date(payload.timestamp).toISOString())) return SUPERSEDED;
  const marked = await markerFacts(storage, actor, marker, { type, url });

  // Cascade blessing changes
  let orphanedBlessings = 0;
  let deniedBlessings = 0;

  if (type === 'pub.polis.post') {
    // Post unpublish: blessed→orphaned, pending→denied
    const cascade = await storage.orphanBlessingsForPost(url);
    orphanedBlessings = cascade.orphaned;
    deniedBlessings = cascade.denied;
  } else if (type === 'pub.polis.comment') {
    // Comment unpublish: reset own blessing to 'pending', so a republish is a
    // fresh request for the post author's own site to decide
    await storage.resetCommentBlessing(url);
  }

  // Emit stream event
  if (type === 'pub.polis.post') {
    await emitEvent(storage, 'pub.polis.post.unpublished', actor, actor, payload.signature, {
      url,
      type,
      ...marked,
    });
  } else {
    // The comment author is the actor; the POST author (target_domain, derived from
    // in_reply_to) must receive this so their blessed-comment cache evicts. Without
    // target_domain the unified stream filter (target_domain == subscriber OR actor
    // == subscriber OR actor∈followed) drops the event for the post author and the
    // withdrawn comment renders forever. Mirrors the blessing.granted payload.
    await emitEvent(storage, 'pub.polis.comment.unpublished', actor, actor, payload.signature, {
      url,
      type,
      in_reply_to: existing.metadata?.in_reply_to,
      root_post: existing.metadata?.root_post,
      target_domain: commentUnpublishTargetDomain(existing.metadata),
      source_domain: actor,
      ...marked,
    });
  }

  const logCb = getLogCallback();
  if (logCb) {
    logCb('api', 'content_unpublished', { type, url, actor, orphaned_blessings: orphanedBlessings, denied_blessings: deniedBlessings }, 'success');
  }

  const result: ContentUnpublishResult = {
    success: true,
    message: 'Content unpublished',
    ...(marked.grant_state && { grant_state: marked.grant_state }),
    type,
    url,
  };
  if (type === 'pub.polis.post') {
    result.orphaned_blessings = orphanedBlessings;
    result.denied_blessings = deniedBlessings;
  }
  return result;
}

// ============================================================================
// CONTENT-CHECK
// ============================================================================

export interface ContentCheckResult {
  exists: boolean;
  type: string;
  url: string;
  version?: string;
  actor?: string;
}

export async function checkContent(
  storage: StorageAdapter,
  type: string,
  url: string,
): Promise<ContentCheckResult> {
  const normalizedUrl = normalizeUrlToMd(url);
  const record = await storage.getContentByTypeAndUrl(type, normalizedUrl);

  if (!record) {
    return { exists: false, type, url: normalizedUrl };
  }

  return {
    exists: true,
    type: record.type,
    url: record.url,
    version: record.version,
    actor: record.actor,
  };
}

// ============================================================================
// CONTENT-QUERY
// ============================================================================

export interface ContentQueryResult {
  count: number;
  records: ContentRecord[];
}

/**
 * The `metadata.*` keys GET /v1/content may filter on, per type.
 * Any other key is a 400 naming these, never a query: an arbitrary key
 * was an unindexed scan of the type's rows for a value nobody documented.
 *
 * ⚠️ A key removed from this list turns a caller's working query into a 400.
 * The list is the documented contract (docs/ds/developer/api-reference.md);
 * an audit of every sender when the list was introduced found none sending a
 * `metadata.*` key at all.
 */
export const CONTENT_METADATA_FILTERS: Readonly<Record<string, readonly string[]>> = {
  'pub.polis.comment': ['in_reply_to', 'root_post'],
  'pub.polis.tag': ['tag', 'target'],
  'pub.polis.attestation': ['predicate', 'subject', 'subject_type', 'subject_version'],
};

/**
 * The types GET /v1/content may search by title (search=<words>): posts, whose
 * registration carries a title. Every word must begin a word of the title.
 * The DS holds titles only, never a post's text, so this is a title search.
 */
export const CONTENT_SEARCH_TYPES: readonly string[] = ['pub.polis.post'];

/** The longest search accepted; a longer one is cut, as the site search does. */
export const CONTENT_SEARCH_MAX = 100;

export async function queryContent(
  storage: StorageAdapter,
  filters: ContentQueryFilters,
  auth: AuthContext,
): Promise<ContentQueryResult | { error: string; status: number }> {
  if (filters.search !== undefined) {
    const search = filters.search.trim().slice(0, CONTENT_SEARCH_MAX);
    if (search !== '' && !CONTENT_SEARCH_TYPES.includes(filters.type)) {
      return {
        error: `search is not available for ${filters.type}; searchable types: ${CONTENT_SEARCH_TYPES.join(', ')}`,
        status: 400,
      };
    }
    filters = { ...filters, search };
  }
  const allowed = CONTENT_METADATA_FILTERS[filters.type] ?? [];
  const unknown = filters.metadataFilters.find((f) => !allowed.includes(f.key));
  if (unknown) {
    const list = allowed.length > 0 ? allowed.map((k) => `metadata.${k}`).join(', ') : 'none';
    return {
      error: `metadata.${unknown.key} is not a filter for ${filters.type}; filterable keys: ${list}`,
      status: 400,
    };
  }

  const records = await storage.queryContent(filters);

  // ⛔ No comment is withheld for want of a blessing. A blessing concerns the
  // post's author alone: it decides what the author's own site shows beside
  // their post, and the author's software applies it there. To everyone else an
  // unblessed comment is a comment like any other, and this read (a post's
  // comments, or an author's) returns every active one, as the count does.
  // Who blessed what is the blessing relationships' answer, for whoever asks.

  return {
    count: records.length,
    records: records.map((r) => publicRecord(r, auth)),
  };
}

/**
 * What a content record shows to everyone but the site that made it.
 *
 * - Its `signature` is withheld. The registration signature covers `{type, url,
 *   version, author, metadata}`, all in this same response, so a reader handed
 *   the signature too would hold the whole signed request. Sending an old one
 *   again is refused (registerContent), and this keeps one from being collected
 *   here at all. No client reads the field: signatures are verified on the
 *   write path, from the request itself.
 * - An `author` that is an email address is shown as the site's domain. A site
 *   may sign its registrations with the email its own `.well-known/polis`
 *   publishes, and no endpoint of this service gives an email out.
 *
 * A caller reading its OWN records gets them whole: it made them.
 */
function publicRecord(record: ContentRecord, auth: AuthContext): ContentRecord {
  if (auth.authenticated && auth.domain !== null && auth.domain === record.actor) {
    return record;
  }
  const { signature: _withheld, ...rest } = record;
  return { ...rest, author: publicAuthor(record.author, record.actor) } as ContentRecord;
}

/** An author as this service may show or log it: never an email address. */
export function publicAuthor(author: string, actor: string): string {
  return typeof author === 'string' && author.includes('@') ? actor : author;
}

/**
 * The old address of a post moved by its author, when the claim holds: the
 * named address is on the same site as the new one and the DS holds a post
 * there registered by the same actor. Anything else is no move (undefined),
 * and the registration is an ordinary new post.
 */
export async function movedPost(
  storage: StorageAdapter,
  type: string,
  url: string,
  actor: string,
  previous: unknown,
): Promise<string | undefined> {
  if (typeof previous !== 'string' || previous === url) return undefined;
  let a: URL, b: URL;
  try {
    a = new URL(previous);
    b = new URL(url);
  } catch {
    return undefined;
  }
  if (a.protocol !== b.protocol || a.host !== b.host) return undefined;
  const old = await storage.getContentByTypeAndUrl(type, previous);
  return old && old.actor === actor ? previous : undefined;
}

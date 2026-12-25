/**
 * Polis Discovery Service - a site announcing it branched (pub.polis.site.branched)
 *
 * A branch makes a new site at a new address from an exported one: the
 * destination's key history carries a HANDOVER, the source's key signing over
 * to the destination's key under the SOURCE's domain (the canonical
 * key-rotation message). Nothing tells the network that happened. This is the
 * optional announcement: the destination presents its handover, the DS checks
 * it against what it witnessed of the source, and delivers one stream event so
 * followers' software can offer the new address to its owner.
 *
 * ⛔ IT SHOWS DESCENT, NEVER CONSENT. Anyone holding the source's key at the
 * handover's instant could have signed it; that the source's owner agrees, or
 * that the source retired, is a different statement (a same-as both sign).
 *
 * ⛔ IT CHANGES NOTHING OF THE SOURCE'S. Its registration, key history, content
 * and every follow are only READ here. The DS never acts for a user: no follow
 * is re-pointed, nothing is frozen.
 *
 * ⛔ NO BRANCH NEEDS IT. Both sites are valid without it, and nothing reads its
 * absence as a fault.
 */

import type { StorageAdapter } from '../storage.ts';
import type { SiteBranchedPayload, WitnessedKeyRecord } from '../types.ts';
import { DEFAULT_CONFIG, type DomainRateLimits } from '../config.ts';
import { DOMAIN_REQUIRED, requireDomain, sameSignature, validateSignedRequestTimestamp, verifyEd25519Signature } from '../validation.ts';
import { emitEvent, refusedByOperator, type LogFn } from '../stream.ts';
import { createWitness, WITNESS_ACTION_SITE_BRANCHED, type WitnessRecord, type WitnessSigner } from '../witness.ts';
import { buildKeyRotationCanonicalJSON } from './keys.ts';

export const SITE_BRANCHED_EVENT = 'pub.polis.site.branched';

/** How long before a branch's registration its handover may be dated. */
export const BRANCH_ANNOUNCE_WINDOW_MS = 30 * 24 * 3600 * 1000;

/**
 * The bytes the destination signs for the request: sorted keys, no
 * whitespace, the same form as every other signed site request.
 */
export function buildSiteBranchedCanonicalJSON(
  domain: string,
  sourceDomain: string,
  transitionSig: string,
  timestamp: string,
): string {
  // Alphabetical: action, domain, source_domain, timestamp, transition_sig
  return JSON.stringify({
    action: 'site-branched',
    domain,
    source_domain: sourceDomain,
    timestamp,
    transition_sig: transitionSig,
  });
}

export interface SiteBranchedResult {
  success: true;
  message: string;
  event_id: number | null;
  witness?: WitnessRecord;
}

/** The key a history held at an instant: valid_from <= t < valid_until. */
export function keyAt(history: WitnessedKeyRecord[], instant: Date): WitnessedKeyRecord | null {
  const t = instant.getTime();
  for (const k of history) {
    const from = new Date(k.valid_from).getTime();
    const until = k.valid_until ? new Date(k.valid_until).getTime() : Infinity;
    if (from <= t && t < until) return k;
  }
  return null;
}

export async function announceBranch(
  storage: StorageAdapter,
  input: SiteBranchedPayload,
  rateLimits: DomainRateLimits = DEFAULT_CONFIG.domainRateLimits,
  logger?: LogFn,
  signer?: WitnessSigner | null,
): Promise<SiteBranchedResult | { error: string; status: number }> {
  const domain = requireDomain(input);
  if (domain === null) {
    return { error: DOMAIN_REQUIRED, status: 400 };
  }
  const h = input.handover;
  const str = (v: unknown) => typeof v === 'string' && v !== '';
  if (!str(input.source_domain) || !h || typeof h !== 'object' || !str(h.old_key) || !str(h.new_key) ||
      !str(h.timestamp) || !str(h.transition_sig) || !str(input.timestamp) || !str(input.signature)) {
    return {
      error: 'Missing required fields: domain, source_domain, handover {old_key, new_key, timestamp, transition_sig}, timestamp, signature',
      status: 400,
    };
  }
  const source = requireDomain({ domain: input.source_domain });
  if (source === null) {
    return { error: 'source_domain must be a plain domain name such as alice.com', status: 400 };
  }
  if (source === domain) {
    return { error: 'A site cannot announce a branch from itself', status: 400 };
  }

  const refusal = await refusedByOperator(storage, domain, SITE_BRANCHED_EVENT);
  if (refusal) return refusal;

  // 1. The request: fresh, and signed by the destination's current key.
  const freshness = validateSignedRequestTimestamp(input.timestamp);
  if (freshness) {
    return { error: `Invalid timestamp: ${freshness}`, status: 400 };
  }
  if (!await storage.getSiteByDomain(domain)) {
    return { error: 'Domain not registered: register the branch first', status: 404 };
  }
  const current = await storage.getCurrentKey(domain);
  if (!current) {
    return { error: 'No current key found for domain', status: 404 };
  }
  const request = buildSiteBranchedCanonicalJSON(domain, source, h.transition_sig, input.timestamp);
  if (!await verifyEd25519Signature(request, input.signature, current.public_key)) {
    return { error: 'Signature verification failed', status: 401 };
  }

  // The request that made an announcement already recorded, sent again. Its
  // signature is on the public stream, so it changes nothing and is not counted.
  const announced = await storage.listEventSignatures(domain, SITE_BRANCHED_EVENT);
  if (announced.some((s) => sameSignature(s, input.signature))) {
    return { error: 'This branch was already announced', status: 409 };
  }

  // Rate limit.
  // ⛔ Counted only now, once the signature has verified: counted earlier, anyone
  // could spend the site's limit with requests it never made.
  const rateResult = await storage.checkRateLimit(domain, 'site-branched', rateLimits.sitesRegister, 3600);
  if (!rateResult.allowed) {
    return { error: `Rate limit exceeded. Try again in ${rateResult.retry_after_seconds} seconds.`, status: 429 };
  }

  // 2. The handover's new key is the key the destination was BORN with here:
  // the one it last registered under, which no earlier key handed over to. (A
  // domain that left and came back under a new key was born again with it.) A site that rotated since still qualifies; a site
  // cannot claim descent through a handover to somebody else's key.
  const destHistory = await storage.getKeyHistory(domain);
  const born = destHistory.filter((k) => k.transition_sig === null).at(-1);
  if (!born || born.public_key !== h.new_key) {
    return { error: "The handover's new key is not the key this site registered with", status: 409 };
  }

  // 3. The handover's old key is the source's key at the handover's instant,
  // as this DS witnessed it.
  const at = new Date(h.timestamp);
  if (isNaN(at.getTime())) {
    return { error: "The handover's timestamp is not a valid ISO 8601 timestamp", status: 400 };
  }
  const sourceHistory = await storage.getKeyHistory(source);
  if (sourceHistory.length === 0) {
    return { error: 'The source is not known to this discovery service', status: 404 };
  }
  const sourceKey = keyAt(sourceHistory, at);
  if (!sourceKey || sourceKey.public_key !== h.old_key) {
    return { error: "The handover's old key is not the key the source held at the handover's time", status: 409 };
  }

  // ⛔ A RETIRED KEY CANNOT VOUCH FOR A BRANCH. Without these two checks,
  // anyone holding a source's old private key (one rotated away from, perhaps
  // because it leaked) could register any domain, date a handover inside that
  // key's old window, and have this DS witness a descent that never happened.
  //   - The key that signed the handover must still be the source's key. A
  //     source that rotates after branching can no longer be announced as an
  //     origin, which is the price of refusing a leaked key.
  //   - The handover must be recent relative to the branch: dated no later
  //     than the destination's registration and no more than
  //     BRANCH_ANNOUNCE_WINDOW_MS before it.
  if (sourceKey.valid_until !== null) {
    return { error: 'The source has rotated away from the key that signed the handover', status: 409 };
  }
  const registered = new Date(born.valid_from).getTime();
  if (at.getTime() > registered || registered - at.getTime() > BRANCH_ANNOUNCE_WINDOW_MS) {
    return { error: "The handover must be dated within 30 days before this site registered", status: 409 };
  }

  // 4. The handover itself: the canonical rotation message under the SOURCE's
  // domain, signed by that key. ⚠️ No freshness window: the handover was made
  // at branch time and is presented later; the request above is what is fresh.
  const handover = buildKeyRotationCanonicalJSON(source, h.old_key, h.new_key, h.timestamp);
  if (!await verifyEd25519Signature(handover, h.transition_sig, h.old_key)) {
    return { error: 'Handover signature verification failed', status: 401 };
  }

  const now = new Date();
  const witness = signer
    ? await createWitness({
      action: WITNESS_ACTION_SITE_BRANCHED,
      domain,
      source_domain: source,
      old_key: h.old_key,
      new_key: h.new_key,
      timestamp: h.timestamp,
      transition_sig: h.transition_sig,
    }, signer, now)
    : null;

  // ⭐ The actor is the destination: the domain whose key verified the request.
  // The source is the subject, so it lives in the payload.
  const eventId = await emitEvent(storage, SITE_BRANCHED_EVENT, domain, domain, input.signature, {
    source_domain: source,
    source_key: h.old_key,
    new_key: h.new_key,
    handover_valid_from: h.timestamp,
    transition_sig: h.transition_sig,
  }, logger);

  logger?.('sites', 'site_branched', { domain, source_domain: source, witnessed: !!witness }, 'success');
  return {
    success: true,
    message: 'Branch announced',
    event_id: eventId,
    ...(witness && { witness }),
  };
}

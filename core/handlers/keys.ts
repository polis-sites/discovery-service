/**
 * Polis Discovery Service - Key Rotation Handler
 *
 * Handles key rotation with transition signature verification.
 * The old key signs a canonical rotation message proving ownership
 * of both old and new keys.
 *
 * Also serves a domain's key history, read-only and unauthenticated.
 * See getDomainKeyHistory below for why it must never be gated.
 */

import type { StorageAdapter } from '../storage.ts';
import type { KeyHistoryRecord, KeyRotatePayload } from '../types.ts';
import { DEFAULT_CONFIG, type DomainRateLimits } from '../config.ts';
import { DOMAIN_REQUIRED, isPublicKey, requireDomain, validateSignedRequestTimestamp, verifyEd25519Signature } from '../validation.ts';
import { emitEvent, refusedByOperator, type LogFn } from '../stream.ts';
import {
  createWitness,
  WITNESS_ACTION_KEY_ROTATION,
  type WitnessRecord,
  type WitnessSigner,
} from '../witness.ts';

/**
 * Build the canonical JSON string for key rotation signature verification.
 * Keys are sorted alphabetically for deterministic output.
 */
export function buildKeyRotationCanonicalJSON(
  domain: string,
  oldKey: string,
  newKey: string,
  timestamp: string,
): string {
  // Alphabetical key order: action, domain, new_key, old_key, timestamp
  return JSON.stringify({
    action: 'key-rotation',
    domain,
    new_key: newKey,
    old_key: oldKey,
    timestamp,
  });
}

export interface KeyRotateResult {
  success: true;
  message: string;
  key_id: number;
  /**
   * This DS's countersignature over the rotation it just
   * verified, including its own clock. The site carries it inside the
   * `public_key_history` entry it witnesses, so the independent date travels
   * with the chain instead of living only in ds_key_history.created_at.
   * Absent when the DS was not configured to witness; never required.
   */
  witness?: WitnessRecord;
}

export async function rotateKey(
  storage: StorageAdapter,
  input: KeyRotatePayload,
  rateLimits: DomainRateLimits = DEFAULT_CONFIG.domainRateLimits,
  logger?: LogFn,
  signer?: WitnessSigner | null,
): Promise<KeyRotateResult | { error: string; status: number }> {
  const domain = requireDomain(input);
  if (domain === null) {
    return { error: DOMAIN_REQUIRED, status: 400 };
  }

  // Validate required fields
  if (!input.domain || !input.old_key || !input.new_key || !input.transition_sig || !input.timestamp) {
    return { error: 'Missing required fields: domain, old_key, new_key, transition_sig, timestamp', status: 400 };
  }

  if (!isPublicKey(input.new_key)) {
    return { error: 'new_key must be an Ed25519 public key: ssh-ed25519 followed by the key in base64', status: 400 };
  }

  if (input.old_key === input.new_key) {
    return { error: 'New key must be different from old key', status: 400 };
  }

  const refusal = await refusedByOperator(storage, domain, 'pub.polis.site.key_rotated');
  if (refusal) return refusal;

  // Check site is registered
  const existing = await storage.getSiteByDomain(domain);
  if (!existing) {
    return { error: 'Domain not registered', status: 404 };
  }

  // Get current key from key history
  const currentKey = await storage.getCurrentKey(domain);
  if (!currentKey) {
    return { error: 'No current key found for domain', status: 404 };
  }

  // This very rotation, sent again: a proxy may repeat a request, and a client
  // told its rotation was refused deletes the new key, which by then is the only
  // one that works. It is answered as the first was, once its signature verifies.
  const isThisRotation = (k: KeyHistoryRecord): boolean =>
    k.public_key === input.new_key && k.transition_sig === input.transition_sig;

  // Verify the old_key matches the current active key
  if (currentKey.public_key !== input.old_key && !isThisRotation(currentKey)) {
    return { error: 'old_key does not match current active key', status: 409 };
  }

  // Reject a rotation whose timestamp is outside the +/-5min window.
  //
  // The ordering check above (old_key === currentKey) stops most replays, but not
  // a request captured in flight and replayed before the real one lands. It also
  // does nothing about a BACKDATED timestamp, and that is the half that matters
  // to the key history: `timestamp` is the value the site publishes as the new
  // key's `valid_from`, and it is what the whole published chain is signed over.
  // The DS is only a trustworthy witness AGAINST BACKDATING while it refuses to
  // witness a rotation stamped with a time that is not now.
  const freshnessError = validateSignedRequestTimestamp(input.timestamp);
  if (freshnessError) {
    return { error: `Invalid rotation timestamp: ${freshnessError}`, status: 400 };
  }

  // Build canonical rotation message and verify transition signature
  const canonical = buildKeyRotationCanonicalJSON(domain, input.old_key, input.new_key, input.timestamp);
  const valid = await verifyEd25519Signature(canonical, input.transition_sig, input.old_key);
  if (!valid) {
    return { error: 'Transition signature verification failed', status: 401 };
  }

  if (isThisRotation(currentKey)) return await rotated(input, domain, currentKey.id, new Date(currentKey.created_at), signer);
  const alreadyHeld = async (): Promise<KeyRotateResult | null> => {
    const k = await storage.getCurrentKey(domain);
    return k !== null && isThisRotation(k) ? await rotated(input, domain, k.id, new Date(k.created_at), signer) : null;
  };

  // ⛔ A BRANCH'S HANDOVER IS NOT A ROTATION OF ITS SOURCE. A site branched to a
  // new domain carries a handover signed over exactly these bytes, under the
  // source's domain, and publishes it. Sent here within the freshness window it
  // would make the branch's key the source's. What tells them apart is whose key
  // the new one is: a branch registers under it, and a site rotating its own key
  // has just made one nobody else has.
  if (await storage.keyKnownElsewhere(input.new_key, domain)) {
    return { error: 'new_key belongs to another site, so this is not a rotation of this one', status: 409 };
  }

  // Rate limit.
  // ⛔ Counted only now, once the signature has verified: counted earlier, anyone
  // could spend the site's limit with requests it never made. Six an hour
  // would keep it from rotating a compromised key.
  const rateResult = await storage.checkRateLimit(domain, 'key-rotate', rateLimits.sitesRegister, 3600);
  if (!rateResult.allowed) {
    // Its first copy may have been the hour's last, recorded since we looked.
    const held = await alreadyHeld();
    if (held) return held;
    return {
      error: `Rate limit exceeded. Try again in ${rateResult.retry_after_seconds} seconds.`,
      status: 429,
    };
  }

  // Atomically close current key and insert new one.
  //
  // `now` is the DS's own clock, and storage stamps the new row's created_at
  // with this same instant — so the witness's `witnessed_at` below is
  // byte-identical to the created_at GET /v1/sites/keys/history serves. One
  // observation, one date, readable from either place.
  const now = new Date();
  const newKeyId = await storage.rotateKey(currentKey.id, domain, input.new_key, now, input.transition_sig);
  if (newKeyId === null) {
    const held = await alreadyHeld();
    if (held) return held;
    return { error: 'old_key does not match current active key', status: 409 };
  }

  const result = await rotated(input, domain, newKeyId, now, signer);

  // Emit stream event
  // The transition signature is the domain's own OLD key handing over — self.
  await emitEvent(storage, 'pub.polis.site.key_rotated', domain, domain, input.transition_sig, {
    old_key_id: currentKey.id,
    new_key_id: newKeyId,
  });

  logger?.('keys', 'key_rotated', { domain, old_key_id: currentKey.id, new_key_id: newKeyId, witnessed: !!result.witness }, 'success');

  return result;
}

/**
 * The answer to a rotation the DS holds, countersigned after the transition
 * signature verified and the row exists. `timestamp` is the value the site
 * publishes as the new key's valid_from, verbatim; `witnessed_at` is the date
 * the site could not choose. The same rotation always gets the same answer.
 */
async function rotated(
  input: KeyRotatePayload,
  domain: string,
  keyId: number,
  recordedAt: Date,
  signer?: WitnessSigner | null,
): Promise<KeyRotateResult> {
  const witness = signer
    ? await createWitness({
        action: WITNESS_ACTION_KEY_ROTATION,
        domain,
        old_key: input.old_key,
        new_key: input.new_key,
        timestamp: input.timestamp,
        transition_sig: input.transition_sig,
      }, signer, recordedAt)
    : null;
  return {
    success: true,
    message: 'Key rotated successfully',
    key_id: keyId,
    ...(witness && { witness }),
  };
}

// ============================================================================
// KEY HISTORY (read-only, unauthenticated)
// ============================================================================

/** One key a domain has held, as served to the public. */
export interface KeyHistoryEntry {
  public_key: string;
  valid_from: string;
  valid_until: string | null;
  transition_sig: string | null;
  /**
   * When the DS ITSELF recorded this key. Not the same fact as `valid_from`,
   * and the difference is the point: `valid_from` comes from the rotating
   * client and is inside the signature, while `created_at` is stamped by the
   * DS and cannot be chosen by the site. It is the evidence against a
   * backdated chain.
   */
  created_at: string;
}

/**
 * A hostname-shaped string: at most 253 characters, dot-separated labels of
 * 1-63 letters, digits, hyphens or underscores. Deliberately looser than
 * isValidDomain (which wants an alphabetic TLD and would refuse an IDN such as
 * `xn--p1ai`): a read of the witness must never refuse a name registration
 * accepted. It bounds the query and refuses what cannot be a registered domain.
 */
function isHostname(name: string): boolean {
  return name.length <= 253 && /^[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*$/.test(name);
}

export interface KeyHistoryResult {
  domain: string;
  keys: KeyHistoryEntry[];
}

/**
 * Serve the key history the DS has witnessed for one domain, oldest first.
 *
 * PUBLIC AND UNAUTHENTICATED, DELIBERATELY. Every entry is a key the site
 * already published, and every transition signature is verifiable by anyone
 * holding the key it succeeds — there is nothing here a reader could not
 * assemble by watching the domain over time. Gating it would make the DS a
 * GATE on identity history rather than a WITNESS to it, which is exactly the
 * middleman dependency that publishing the chain from the site exists to
 * remove: a verifier who needs a credential to check a site's history is a
 * verifier who cannot check it.
 *
 * A domain that never registered, or one with no recorded keys, returns an EMPTY LIST
 * rather than 404. "I witnessed nothing" is an answer; a 404 is an error the
 * caller has to interpret, and the two are not the same claim.
 */
export async function getDomainKeyHistory(
  storage: StorageAdapter,
  domain: string,
): Promise<KeyHistoryResult | { error: string; status: number }> {
  const lower = domain.toLowerCase();
  if (!isHostname(lower)) {
    return { error: 'domain must be a hostname of at most 253 characters', status: 400 };
  }
  const rows = await storage.getKeyHistory(lower);
  return {
    domain: lower,
    keys: rows.map((r) => ({
      public_key: r.public_key,
      valid_from: r.valid_from,
      valid_until: r.valid_until,
      transition_sig: r.transition_sig,
      created_at: r.created_at,
    })),
  };
}

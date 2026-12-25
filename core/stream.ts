/**
 * Polis Discovery Service - Stream Event Helpers
 *
 * Platform-independent event emission and policy-based blocking.
 * Reaches the database only through StorageAdapter.
 * All blocking decisions are driven by operator policies stored in
 * the ds_operator_policies table.
 */

import type { StorageAdapter } from './storage.ts';
import type { StreamEvent } from './types.ts';
import { evaluate, type Policy, type EvalContext } from './policy.ts';

/**
 * Events whose stored signature is a REGISTRATION's: it covers the request that
 * registered the content or site, not the event. Nobody can check it against
 * the event (the request's metadata is not in it), and a registration in the
 * older form signs no time, so publishing it hands any reader a request they
 * can send again. The stream answers these without the field.
 */
export const REGISTRATION_SIGNED_EVENTS: ReadonlySet<string> = new Set([
  'pub.polis.post.published',
  'pub.polis.post.republished',
  'pub.polis.comment.published',
  'pub.polis.comment.republished',
  'pub.polis.comment.blessing.requested',
  'pub.polis.tag.applied',
  'pub.polis.attestation.issued',
  'pub.polis.attestation.withdrawn',
  'pub.polis.site.registered',
  'pub.polis.site.reregistered',
]);

/**
 * Events whose signature covers a request that carries its own time, so it is
 * worthless to a stranger after five minutes, and which readers may use: the
 * witness spec rebuilds a blessing decision from it. A test fails when the
 * service can emit a type that is in neither list.
 */
export const REQUEST_SIGNED_EVENTS: ReadonlySet<string> = new Set([
  'pub.polis.post.unpublished',
  'pub.polis.comment.unpublished',
  'pub.polis.comment.blessing.granted',
  'pub.polis.comment.blessing.denied',
  'pub.polis.tag.removed',
  'pub.polis.site.key_rotated',
  'pub.polis.site.branched',
  'pub.polis.follow.announced',
  'pub.polis.follow.removed',
  'pub.polis.actor.registered',
  'pub.polis.actor.reregistered',
  'pub.polis.actor.withdrawn',
]);

/** Stream events as the service publishes them: without a registration's signature. */
export function withoutRegistrationSignatures(events: StreamEvent[]): StreamEvent[] {
  return events.map((e) => {
    if (!REGISTRATION_SIGNED_EVENTS.has(e.type)) return e;
    const { signature: _withheld, ...rest } = e;
    return rest;
  });
}

/** Structured log callback for observability. */
export type LogFn = (source: string, action: string, params: Record<string, unknown>, result: string, detail?: string) => void;

/** Module-level default logger. Set once at startup via setDefaultLogger(). */
let _defaultLogger: LogFn | undefined;

/** Set the default logger for stream operations. Called at server startup. */
export function setDefaultLogger(logger: LogFn): void {
  _defaultLogger = logger;
}

/**
 * Module-level DS operator policies cache.
 * Set to null to force reload from DB on next isBlocked() call.
 * Invalidated on admin API writes; also refreshes on TTL expiry.
 */
let _dsPolicies: Policy[] | null = null;
let _dsPoliciesLoadedAt = 0;
const POLICY_CACHE_TTL_MS = 30_000; // 30 seconds

/** Set the DS operator policies (called at startup or on cache invalidation). */
export function setDSPolicies(policies: Policy[]): void {
  _dsPolicies = policies;
  _dsPoliciesLoadedAt = Date.now();
}

/** Invalidate the policy cache so next eval reloads from DB. */
export function invalidateDSPolicies(): void {
  _dsPolicies = null;
  _dsPoliciesLoadedAt = 0;
}

/**
 * Load operator policies, using cache when fresh.
 * Falls back to empty array (fail-closed handled by caller).
 * Read by isBlocked (ingestion) and by listing.ts (what this service promotes).
 */
export async function loadOperatorPolicies(storage: StorageAdapter): Promise<Policy[]> {
  const now = Date.now();
  if (_dsPolicies !== null && (now - _dsPoliciesLoadedAt) < POLICY_CACHE_TTL_MS) {
    return _dsPolicies;
  }

  const rows = await storage.getOperatorPolicies();
  const policies: Policy[] = rows.map(r => ({
    active: r.active,
    policy: r.policy,
  }));
  _dsPolicies = policies;
  _dsPoliciesLoadedAt = now;
  return policies;
}

/**
 * Check if an actor or event type is blocked by operator policies.
 *
 * All blocking decisions are now driven by the ds_operator_policies table.
 * Domain blocks, type blocks, and stream mode have been consolidated into
 * policy rules (e.g., "deny all from all at evil.com").
 *
 * @returns {blocked: boolean, reason: string, rule?: string}
 */
export async function isBlocked(
  storage: StorageAdapter,
  actor: string,
  eventType: string,
  logger?: LogFn,
): Promise<{ blocked: boolean; reason: string; rule?: string }> {
  const log = logger ?? _defaultLogger;
  try {
    const policies = await loadOperatorPolicies(storage);
    const ctx: EvalContext = {};
    const result = evaluate(policies, { type: eventType, actorDomain: actor }, ctx, 'operator');

    if (result.matched && result.decision === 'deny') {
      return {
        blocked: true,
        reason: `Denied by operator policy: ${result.rule}`,
        rule: result.rule,
      };
    }

    return { blocked: false, reason: '' };
  } catch (error) {
    // On error, fail closed (block the event — safer than allowing a potentially blocked actor)
    log?.('stream', 'block_check_error', { error: String(error) }, 'error');
    return { blocked: true, reason: 'Block check failed — fail closed' };
  }
}

/**
 * The refusal a write gets when the operator's rules deny its domain, or null.
 *
 * ⭐ Every write that adds something asks this, naming the event it would
 * record, BEFORE any key fetch or signature check: a denied write is refused
 * out loud, not accepted with its event dropped. ⛔ Leaving is never refused:
 * unregisterSite, unregisterContent and unpublishContent don't ask, so a
 * blocked domain can still take down what it put here.
 */
export async function refusedByOperator(
  storage: StorageAdapter,
  domain: string,
  eventType: string,
): Promise<{ error: string; status: 403 | 503 } | null> {
  const r = await isBlocked(storage, domain, eventType);
  if (!r.blocked) return null;
  // No rule: the rules could not be read. That is not a verdict on the domain.
  if (r.rule === undefined) {
    return { error: "This service's rules could not be read just now. Try again later.", status: 503 };
  }
  return { error: r.reason, status: 403 };
}

// Validate payload shape at the dispatch boundary before storage.
//
// Today every caller passes well-formed payloads, but the storage layer
// accepts `Record<string, unknown>` and serializes via sql.json() with no
// guardrail. A future handler that forwards an external object (or a bug
// that produces Infinity / NaN / circular refs / BigInt) would silently
// corrupt a row that downstream readers can't parse. Validate at emit
// time so the bad row never lands.
const MAX_PAYLOAD_DEPTH = 8;
const MAX_PAYLOAD_SIZE_BYTES = 256 * 1024; // 256KB

/**
 * Return null if the payload is safe to persist, or a string describing
 * why it isn't. Checks: max nesting depth, no non-finite numbers, JSON
 * roundtrips (catches circular refs / BigInt), serialized size <= 256KB.
 */
function validateEventPayload(payload: Record<string, unknown>): string | null {
  const visit = (v: unknown, depth: number): string | null => {
    if (depth > MAX_PAYLOAD_DEPTH) return `exceeds max depth ${MAX_PAYLOAD_DEPTH}`;
    if (v === null) return null;
    const t = typeof v;
    if (t === 'number' && !Number.isFinite(v as number)) return 'non-finite number';
    if (t === 'bigint') return 'bigint not serializable';
    if (t === 'function' || t === 'symbol') return `unsupported type ${t}`;
    if (Array.isArray(v)) {
      for (const item of v) {
        const err = visit(item, depth + 1);
        if (err) return err;
      }
      return null;
    }
    if (t === 'object') {
      for (const key of Object.keys(v as Record<string, unknown>)) {
        const err = visit((v as Record<string, unknown>)[key], depth + 1);
        if (err) return err;
      }
    }
    return null;
  };

  const shapeErr = visit(payload, 0);
  if (shapeErr) return shapeErr;

  let serialized: string;
  try {
    serialized = JSON.stringify(payload);
  } catch (err) {
    return `JSON.stringify failed: ${String(err)}`;
  }
  if (serialized.length > MAX_PAYLOAD_SIZE_BYTES) {
    return `exceeds max size ${MAX_PAYLOAD_SIZE_BYTES} bytes (got ${serialized.length})`;
  }
  return null;
}

/** The three facts every stored event carries. */
export interface EventProvenance {
  signed_by: string;
  principal: string;
  authority: string;
}

/**
 * Record who signed an event, on whose behalf, and under what authority.
 *
 * `signedBy` is the domain whose published key the stored `signature` was
 * verified against. `principal` is the event's `actor` — the party it is about.
 *
 * ⛔ ACCEPT AND RECORD. NEVER REJECT. Nothing here can stop an event: a
 * missing grant is a fact to record, never a verdict. That is what keeps the DS
 * a witness rather than an enforcer.
 *
 * ⚠️ `self` short-circuits with no lookup — the ordinary case, and today nearly
 * all of them. Otherwise the DS answers from its own registration rows:
 * a grant URL, `none`, `withdrawn`, or `unknown` when the rows could not be
 * read. ⛔ This does NOT verify a delegated event's chain — the actor's
 * signature against the grant, the embedded artifact, freshness. Nothing
 * does yet, and a grant URL here means only "a registered grant names this signer".
 *
 * ⛔ The result is written once. A later withdrawal is PROSPECTIVE and never
 * rewrites a stored row, the same rule as "terms are not retroactive".
 */
export async function eventProvenance(
  storage: StorageAdapter,
  type: string,
  principal: string,
  signedBy: string,
  logger?: LogFn,
): Promise<EventProvenance> {
  const log = logger ?? _defaultLogger;
  const p = principal.toLowerCase();
  const s = signedBy.toLowerCase();
  if (s === p) {
    return { signed_by: s, principal: p, authority: 'self' };
  }

  let authority: string;
  try {
    const grant = await storage.findCustodyGrant(p, s);
    if (!grant) {
      authority = 'none';
    } else if (grant.withdrawn) {
      authority = 'withdrawn';
    } else {
      authority = grant.url;
    }
  } catch (error) {
    log?.('stream', 'event_authority_unknown', {
      type,
      principal: p,
      signed_by: s,
      error: String(error),
    }, 'error');
    authority = 'unknown';
  }

  // ⚠️ A security event for WITHDRAWN only. `none` will be the common case for
  // a long time and is not a defect; alerting on it would be noise that trains
  // people to ignore the one that matters.
  if (authority === 'withdrawn') {
    log?.('security', 'event_authority_withdrawn', {
      type,
      principal: p,
      signed_by: s,
    }, 'error', 'an event was signed by a party whose custody grant from the principal has been withdrawn — recorded, not rejected');
  }
  return { signed_by: s, principal: p, authority };
}

/**
 * Emit an event to the discovery stream.
 *
 * ⛔ FIRE-AND-FORGET. NOTHING HERE MAY FAIL THE OPERATION THAT CAUSED IT.
 * Every outcome returns null and logs: an invalid payload, a blocked actor, an
 * error before the insert, or a storage failure to insert.
 *
 * ⚠️ The failure that must stay LOUD is the last one: it used to be that a
 * failed insert left NO trace, because storage swallowed the error and returned
 * null. It is now logged `db`/`event_insert_failed` at error level with the
 * actor, the type and the cause — the only signal there is, and what an alert
 * matches on.
 *
 * ⛔ AND IT MUST NOT BE PROMOTED TO A FAILED REQUEST, however tempting. The
 * primary write is not in the same transaction and has already committed, so a
 * 500 would report failure for work that was done — and for a key rotation it
 * would be unrepairable: both rotation clients discard the new private key when
 * the DS errors, leaving the DS's witnessed chain naming a key the site can
 * never sign with, every retry a 409, and a chain is append-only. A lost
 * announcement is recoverable; that is not. Write + event in one transaction would be
 * the complete answer.
 *
 * `signedBy` is REQUIRED and has no default: the domain whose key
 * verified `signature`. A default of `actor` would let a new call site record
 * `self` for an event somebody else signed, and nothing would notice.
 */
export async function emitEvent(
  storage: StorageAdapter,
  type: string,
  actor: string,
  signedBy: string,
  signature: string,
  payload: Record<string, unknown>,
  logger?: LogFn,
): Promise<number | null> {
  const log = logger ?? _defaultLogger;
  let provenance: EventProvenance;
  try {
    const payloadErr = validateEventPayload(payload);
    if (payloadErr) {
      log?.('stream', 'event_payload_invalid', {
        actor,
        type,
        reason: payloadErr,
      }, 'error');
      return null;
    }

    const blockResult = await isBlocked(storage, actor, type, log);
    if (blockResult.blocked) {
      log?.('stream', 'event_blocked', {
        actor,
        type,
        block_kind: 'policy',
        rule: blockResult.rule ?? '',
        reason: blockResult.reason,
      }, 'error');
      return null;
    }

    provenance = await eventProvenance(storage, type, actor, signedBy, log);
  } catch (error) {
    log?.('stream', 'event_emit_error', { error: String(error) }, 'error');
    return null;
  }

  try {
    const event = await storage.insertEvent({
      type,
      actor: actor.toLowerCase(),
      signature,
      payload,
      ...provenance,
    });
    return event?.id ?? null;
  } catch (error) {
    log?.('db', 'event_insert_failed', { actor, type }, 'error', String(error));
    return null;
  }
}

// Exported for testing — see core_test.ts.
export const __test_validateEventPayload = validateEventPayload;

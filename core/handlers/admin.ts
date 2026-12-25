/**
 * Polis Discovery Service - Admin Handlers
 *
 * Pure business logic for operator-only admin endpoints:
 * operator policy management, convenience block helpers, stream-purge.
 *
 * The operator policy table (ds_operator_policies) is the single source of
 * truth for all content blocking decisions. Domain blocks, type blocks, and
 * stream mode have been consolidated into policy rules.
 */

import type { StorageAdapter } from '../storage.ts';
import { isAtOrUnder, parseRule, type ParsedRule } from '../policy.ts';
import { isValidDomain } from '../validation.ts';

// ============================================================================
// OPERATOR POLICY TYPES
// ============================================================================

export interface OperatorPolicy {
  id: number;
  /**
   * Evaluation order: rules are read in ascending position (ties by id),
   * first match wins. Not contiguous and may be negative: a rule placed first
   * takes one less than the current first.
   */
  position: number;
  active: boolean;
  policy: string;
  reason: string | null;
  created_at: string;
  updated_at: string;
}

/** Where a written rule goes in the evaluation order. */
export type PolicyPlacement = { at: 'first' | 'last' } | { before: number };

/** What a PATCH may change on one row. */
export interface OperatorPolicyChanges {
  active?: boolean;
  policy?: string;
  reason?: string | null;
  placement?: PolicyPlacement;
}

/** Storage throws this when a `before` id names no row. */
export class UnknownPolicyError extends Error {
  constructor(readonly id: number) {
    super(`Policy ${id} not found`);
  }
}

/**
 * The outcome every admin write reports, and admin_audit_log records:
 * done, refused as invalid (400), or aimed at a row that does not exist (404).
 */
export type AdminOutcome = 'success' | 'refused' | 'not_found';

export interface AdminRefusal {
  error: string;
  status: 400 | 404;
  outcome: 'refused' | 'not_found';
}

const refused = (error: string): AdminRefusal => ({ error, status: 400, outcome: 'refused' });
const notFound = (id: number): AdminRefusal => ({ error: `Policy ${id} not found`, status: 404, outcome: 'not_found' });

export function isRefusal(v: unknown): v is AdminRefusal {
  return typeof v === 'object' && v !== null && 'error' in v && 'outcome' in v;
}

// ============================================================================
// VALIDATION (every rule the admin API stores goes through here)
// ============================================================================

const MAX_RULE_LENGTH = 500;
const MAX_REASON_LENGTH = 500;

/**
 * validateOperatorRule parses a rule with the OPERATOR parser (Layer 3), the
 * one stream ingestion and listing evaluate it with. A rule that would be
 * skipped at evaluation is refused at write instead of stored.
 *
 * ⛔ A rule covering a domain with its subdomains (`at *.<domain>`) is refused
 * when it would take in `ownHost`, this service's own address: an operator who
 * hosts sites beside it (ds.polis.pub beside alice.polis.pub) would block every
 * one of them.
 */
export function validateOperatorRule(policy: unknown, ownHost: string): { rule: string; parsed: ParsedRule } | AdminRefusal {
  if (!policy || typeof policy !== 'string') {
    return refused('policy is required and must be a string');
  }
  if (policy.length > MAX_RULE_LENGTH) {
    return refused(`policy must be ${MAX_RULE_LENGTH} characters or fewer`);
  }
  const rule = policy.trim().split(/\s+/).join(' ');
  const parsed = parseRule(rule, 'operator');
  if (!parsed) {
    return refused(`Invalid operator policy rule: ${policy}`);
  }
  if (parsed.subdomains) {
    if (!isValidDomain(parsed.domain!)) {
      return refused(`*.${parsed.domain} must be *. followed by a domain name (e.g. *.spam.example.com)`);
    }
    if (isAtOrUnder(ownHost, parsed.domain!)) {
      return refused(`*.${parsed.domain} covers this service's own address (${ownHost}), and with it every site hosted beside it. Name the sites, or a narrower domain`);
    }
  } else if (parsed.domain?.includes('*')) {
    return refused(`${parsed.domain} matches no domain: write *.<domain> for a domain and everything under it`);
  }
  return { rule, parsed };
}

export function validateReason(reason: unknown): string | undefined | AdminRefusal {
  if (reason === undefined || reason === null) return undefined;
  if (typeof reason !== 'string') return refused('reason must be a string');
  if (reason.length > MAX_REASON_LENGTH) return refused(`reason must be ${MAX_REASON_LENGTH} characters or fewer`);
  return reason;
}

/**
 * parsePlacement reads a request's `position` ('first' | 'last') or `before`
 * (a policy id). Neither given is undefined (the caller's default applies).
 */
export function parsePlacement(input: { position?: unknown; before?: unknown }): PolicyPlacement | undefined | AdminRefusal {
  const hasPosition = input.position !== undefined && input.position !== null;
  const hasBefore = input.before !== undefined && input.before !== null;
  if (hasPosition && hasBefore) return refused('give position or before, not both');
  if (hasPosition) {
    if (input.position !== 'first' && input.position !== 'last') {
      return refused("position must be 'first' or 'last'");
    }
    return { at: input.position };
  }
  if (hasBefore) {
    const b = input.before;
    if (typeof b !== 'number' || !Number.isInteger(b) || b <= 0) {
      return refused('before must be a policy id (a positive integer)');
    }
    return { before: b };
  }
  return undefined;
}

/**
 * defaultPlacement: where a rule goes when the operator does not say.
 * ⭐ SPECIFIC BEFORE GENERAL. A rule naming a domain (`at <domain>`) is an
 * exception to the broad rules, so it goes FIRST, ahead of every catch-all
 * (and of older rules about the same domain: the newest decision about a site
 * wins). Any other rule goes LAST. Without this, a block or a per-site deny
 * appended after `allow pub.polis.post from all` (or after the catch-all
 * listing allow) would never match.
 */
export function defaultPlacement(parsed: ParsedRule): PolicyPlacement {
  return parsed.domain ? { at: 'first' } : { at: 'last' };
}

async function policyExists(storage: StorageAdapter, id: number): Promise<boolean> {
  return (await storage.getOperatorPolicies()).some((p) => p.id === id);
}

// ============================================================================
// GET OPERATOR POLICIES
// ============================================================================

/** Every operator policy, in evaluation order. */
export async function getOperatorPolicies(
  storage: StorageAdapter,
): Promise<OperatorPolicy[]> {
  return await storage.getOperatorPolicies();
}

// Paginated listing for the admin API.
export const POLICY_LIST_DEFAULT_LIMIT = 200;
export const POLICY_LIST_MAX_LIMIT = 1000;

export interface OperatorPolicyListResult {
  policies: OperatorPolicy[];
  cursor: string;
  has_more: boolean;
}

/**
 * List operator policies in evaluation order, with cursor pagination. The
 * cursor is `<position>:<id>` of the last row in the previous page. Caller
 * passes `""` (or omits it) for the first page; an empty cursor in the result
 * indicates no further pages.
 *
 * Fails soft: out-of-range `limit` is clamped, a malformed `cursor` starts
 * from the beginning. The caller (admin route) is operator-only.
 */
export async function listOperatorPolicies(
  storage: StorageAdapter,
  opts: { limit?: number; cursor?: string } = {},
): Promise<OperatorPolicyListResult> {
  let limit = opts.limit ?? POLICY_LIST_DEFAULT_LIMIT;
  if (!Number.isFinite(limit) || limit <= 0) limit = POLICY_LIST_DEFAULT_LIMIT;
  if (limit > POLICY_LIST_MAX_LIMIT) limit = POLICY_LIST_MAX_LIMIT;

  let after: { position: number; id: number } | undefined;
  const m = /^(-?\d+):(\d+)$/.exec(opts.cursor ?? '');
  if (m) after = { position: parseInt(m[1], 10), id: parseInt(m[2], 10) };

  // Over-fetch by 1 to detect has_more without a second query.
  const rows = await storage.listOperatorPolicies({ limit: limit + 1, after });
  const hasMore = rows.length > limit;
  const page = hasMore ? rows.slice(0, limit) : rows;
  const last = page[page.length - 1];
  const cursor = last ? `${last.position}:${last.id}` : '';

  return { policies: page, cursor, has_more: hasMore };
}

// ============================================================================
// ADD OPERATOR POLICY
// ============================================================================

export interface AddPolicyResult {
  success: true;
  id: number;
  position: number;
  rule: string;
}

export async function addOperatorPolicy(
  storage: StorageAdapter,
  ownHost: string,
  policy: unknown,
  reason?: unknown,
  placementInput: { position?: unknown; before?: unknown } = {},
): Promise<AddPolicyResult | AdminRefusal> {
  const v = validateOperatorRule(policy, ownHost);
  if (isRefusal(v)) return v;
  const r = validateReason(reason);
  if (isRefusal(r)) return r;
  const explicit = parsePlacement(placementInput);
  if (isRefusal(explicit)) return explicit;
  const placement = explicit ?? defaultPlacement(v.parsed);
  if ('before' in placement && !(await policyExists(storage, placement.before))) {
    return notFound(placement.before);
  }
  try {
    const result = await storage.addOperatorPolicy(v.rule, r, placement);
    return { success: true, id: result.id, position: result.position, rule: v.rule };
  } catch (err) {
    if (err instanceof UnknownPolicyError) return notFound(err.id);
    throw err;
  }
}

// ============================================================================
// REMOVE OPERATOR POLICY
// ============================================================================

export async function removeOperatorPolicy(
  storage: StorageAdapter,
  id: number,
): Promise<{ success: true; message: string } | AdminRefusal> {
  if (!(await storage.removeOperatorPolicy(id))) return notFound(id);
  return { success: true, message: `Policy ${id} removed` };
}

// ============================================================================
// UPDATE OPERATOR POLICY (enable/disable, rewrite, move)
// ============================================================================

export interface UpdatePolicyInput {
  active?: unknown;
  policy?: unknown;
  reason?: unknown;
  position?: unknown;
  before?: unknown;
}

export async function updateOperatorPolicy(
  storage: StorageAdapter,
  ownHost: string,
  id: number,
  input: UpdatePolicyInput,
): Promise<{ success: true; message: string } | AdminRefusal> {
  const changes: OperatorPolicyChanges = {};
  if (input.active !== undefined) {
    if (typeof input.active !== 'boolean') return refused('active must be a boolean');
    changes.active = input.active;
  }
  if (input.policy !== undefined) {
    const v = validateOperatorRule(input.policy, ownHost);
    if (isRefusal(v)) return v;
    changes.policy = v.rule;
  }
  if (input.reason !== undefined) {
    const r = validateReason(input.reason);
    if (isRefusal(r)) return r;
    changes.reason = r ?? null;
  }
  const placement = parsePlacement(input);
  if (isRefusal(placement)) return placement;
  if (placement) changes.placement = placement;
  if (Object.keys(changes).length === 0) {
    return refused('nothing to change: give active, policy, reason, position or before');
  }
  if (!(await policyExists(storage, id))) return notFound(id);
  if (placement && 'before' in placement && !(await policyExists(storage, placement.before))) {
    return notFound(placement.before);
  }
  try {
    if (!(await storage.updateOperatorPolicy(id, changes))) return notFound(id);
  } catch (err) {
    if (err instanceof UnknownPolicyError) return notFound(err.id);
    throw err;
  }
  const what = [
    changes.active !== undefined ? (changes.active ? 'enabled' : 'disabled') : '',
    changes.policy !== undefined ? 'rewritten' : '',
    changes.reason !== undefined ? 'reason set' : '',
    changes.placement ? 'moved' : '',
  ].filter(Boolean).join(', ');
  return { success: true, message: `Policy ${id} ${what}` };
}

// ============================================================================
// CONVENIENCE: BLOCK/UNBLOCK DOMAIN (translates to policy rules)
// ============================================================================

function blockedDomain(domain: unknown): string | AdminRefusal {
  if (typeof domain !== 'string' || !isValidDomain(domain.trim())) {
    return refused('domain is required and must be a domain name (e.g. spam.example.com)');
  }
  return domain.trim().toLowerCase();
}

/** What a rule names: the domain alone, or (`subdomains: true`) the domain and every name under it. */
function blockTarget(domain: unknown, subdomains: unknown): string | AdminRefusal {
  if (subdomains !== undefined && typeof subdomains !== 'boolean') return refused('subdomains must be a boolean');
  const d = blockedDomain(domain);
  if (isRefusal(d)) return d;
  return subdomains ? `*.${d}` : d;
}

/**
 * blockDomain writes `deny all from all at <domain>` (or `at *.<domain>`) FIRST
 * in the order, so it wins over every catch-all allow (the seeded `allow
 * pub.polis.post from all` among them).
 */
export async function blockDomain(
  storage: StorageAdapter,
  ownHost: string,
  domain: unknown,
  reason?: unknown,
  subdomains?: unknown,
): Promise<{ success: true; id: number; position: number; rule: string } | AdminRefusal> {
  const target = blockTarget(domain, subdomains);
  if (isRefusal(target)) return target;
  const v = validateOperatorRule(`deny all from all at ${target}`, ownHost);
  if (isRefusal(v)) return v;
  const r = validateReason(reason);
  if (isRefusal(r)) return r;
  const result = await storage.addOperatorPolicy(v.rule, r, { at: 'first' });
  return { success: true, id: result.id, position: result.position, rule: v.rule };
}

/**
 * unblockDomain removes the block of the form asked for, and only that: the
 * domain's own, or the one that also covers its subdomains. When another block
 * still covers the domain, the answer names it.
 */
export async function unblockDomain(
  storage: StorageAdapter,
  domain: unknown,
  subdomains?: unknown,
): Promise<{ success: true; message: string; removed: number } | AdminRefusal> {
  const target = blockTarget(domain, subdomains);
  if (isRefusal(target)) return target;
  // Single atomic DELETE matching "deny all from all at <target>"
  // (case-insensitive). Replaces a prior list+iterate+N-deletes loop
  // that left partial state if the second/third delete failed.
  const removed = await storage.removeOperatorPoliciesByRule(`deny all from all at ${target}`);
  const other = (await storage.getOperatorPolicies()).find((p) => {
    const r = p.active ? parseRule(p.policy, 'operator') : null;
    if (!r || r.action !== 'deny' || r.type !== 'all' || r.source !== 'all' || r.target || !r.domain) return false;
    const d = target.replace(/^\*\./, '');
    return r.subdomains ? isAtOrUnder(d, r.domain) : r.domain.toLowerCase() === d;
  });
  const still = other ? `; policy ${other.id} still blocks it: ${other.policy}` : '';
  if (removed === 0) {
    return { error: `Domain ${target} is not blocked${still}`, status: 404, outcome: 'not_found' };
  }
  return { success: true, message: `Domain ${target} unblocked${still}`, removed };
}

// ============================================================================
// STREAM PURGE (kept — event data cleanup, not policy)
// ============================================================================

export interface PurgeInput {
  actor?: string;
  type?: string;
  before?: string;
}

export interface PurgeResult {
  success: true;
  message: string;
  purged_count: number;
}

export async function purgeEvents(
  storage: StorageAdapter,
  input: PurgeInput,
): Promise<PurgeResult | { error: string; status: number }> {
  // At least one filter required
  if (!input.actor && !input.type && !input.before) {
    return {
      error: 'At least one filter required: actor, type, or before',
      status: 400,
    };
  }

  const count = await storage.purgeEvents(input);

  return {
    success: true,
    message: `Purged ${count} events`,
    purged_count: count,
  };
}

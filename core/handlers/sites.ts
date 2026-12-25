/**
 * Polis Discovery Service - Site Registration Handlers
 *
 * Pure business logic for site registration, checking, and unregistration.
 * No HTTP framework or platform dependencies.
 */

import type { StorageAdapter } from '../storage.ts';
import type { SiteListSort, SiteListResult } from '../types.ts';
import { DEFAULT_CONFIG, type DomainRateLimits } from '../config.ts';
import {
  DOMAIN_REQUIRED,
  getLogCallback,
  KEY_FETCH_HINT,
  requireDomain,
  fetchWellKnownPolis,
  verifyEd25519Signature,
  createServiceAttestation,
  buildSiteCanonicalJSON,
  validateDomainSafety,
  sameSignature,
  validateSignedRequestTimestamp,
} from '../validation.ts';
import { emitEvent, refusedByOperator } from '../stream.ts';
import { loadListingFilter, parseListingParam } from '../listing.ts';

/** The largest `version` the database's column holds. */
const MAX_VERSION = 2_147_483_647;

// ============================================================================
// SITES-REGISTER
// ============================================================================

export interface SiteRegisterInput {
  version: number;
  action: 'register';
  domain: string;
  /** When it was signed (ISO 8601, within ±5 minutes). Absent in the older form. */
  timestamp?: string;
  signature: string;
}

export interface SiteRegisterResult {
  success: true;
  message: string;
  domain: string;
  registry_url: string;
  created_at: string;
  service_attestation: string;
}

export async function registerSite(
  storage: StorageAdapter,
  input: SiteRegisterInput,
  dsPrivateKey: string,
  dsPublicUrl: string,
  rateLimits: DomainRateLimits = DEFAULT_CONFIG.domainRateLimits,
  dsKeyId: string = 'ds-primary',
): Promise<SiteRegisterResult | { error: string; status: number }> {
  const domain = requireDomain(input);
  if (domain === null) {
    return { error: DOMAIN_REQUIRED, status: 400 };
  }
  // ⛔ The two site requests sign the same fields, so the action is what keeps a
  // signature made for one from being accepted here as the other.
  if (input.action !== 'register') {
    return { error: 'action must be "register"', status: 400 };
  }
  if (!Number.isInteger(input.version) || Math.abs(input.version) > MAX_VERSION) {
    return { error: 'version must be a 32-bit integer', status: 400 };
  }

  // SSRF protection
  const domainSafety = validateDomainSafety(domain);
  if (!domainSafety.safe) {
    return { error: domainSafety.reason!, status: 400 };
  }

  const refusal = await refusedByOperator(storage, domain, 'pub.polis.site.registered');
  if (refusal) return refusal;

  if (input.timestamp !== undefined) {
    const tsError = validateSignedRequestTimestamp(input.timestamp);
    if (tsError !== null) {
      return { error: tsError, status: 400 };
    }
  }

  // The key, and what the site says of itself, come from its own
  // .well-known/polis. ⛔ Never from the request: only the signed fields of a
  // request are its owner's, and anyone can send the rest.
  let publicKey: string;
  let email: string | undefined;
  let authorName: string | undefined;
  try {
    const wellKnownUrl = `https://${domain}/.well-known/polis`;
    const wkp = await fetchWellKnownPolis(wellKnownUrl);
    publicKey = wkp.publicKey;
    email = wkp.email;
    authorName = wkp.authorName;
  } catch (err) {
    getLogCallback()?.('api', 'public_key_fetch_failed', { actor: domain, error: (err as Error).message }, 'error');
    return {
      error: `Failed to fetch .well-known/polis from ${domain}. ${KEY_FETCH_HINT}`,
      status: 400,
    };
  }

  // Verify signature
  const canonical = buildSiteCanonicalJSON(input.version, input.action, domain, input.timestamp);
  const valid = await verifyEd25519Signature(canonical, input.signature, publicKey);
  if (!valid) {
    return { error: 'Signature verification failed', status: 401 };
  }

  // Check if already registered
  const existing = await storage.getSiteByDomain(domain);

  if (existing) {
    // Check if key matches current active key
    const currentKey = await storage.getCurrentKey(domain);
    if (currentKey && currentKey.public_key === publicKey) {
      // Same key, no-op
      return {
        success: true,
        message: 'Site already registered',
        domain,
        registry_url: existing.registry_url,
        created_at: existing.created_at,
        service_attestation: existing.service_attestation,
      };
    }

    // Different key — reject, must use /v1/sites/keys/rotate
    if (currentKey && currentKey.public_key !== publicKey) {
      return {
        error: 'Key mismatch. Use key rotation endpoint to rotate keys.',
        status: 409,
      };
    }
  }

  // A site that left stays gone until its owner signs again. Leaving deletes the
  // row, so what remains is the event each earlier registration produced. A
  // signature on one of those was used already. A request with no signed time
  // cannot be told from a copy of an earlier one, so once a site has registered
  // here it needs one.
  const accepted = await storage.listSiteRegistrationSignatures(domain);
  if (input.timestamp === undefined ? accepted.length > 0 || existing !== null : accepted.some((s) => sameSignature(s, input.signature))) {
    return {
      error: 'This site registered here before, so registering it again needs a newly signed, timestamped request. Upgrade polis, then try again.',
      status: 409,
    };
  }

  // Rate limit.
  // ⛔ Counted only now, once the signature has verified: counted earlier, anyone
  // could spend the site's limit with requests it never made.
  // And only for a registration that writes something: a registration's signature
  // is public and carries no time, so anyone can send it again and it verifies.
  const rateResult = await storage.checkRateLimit(domain, 'sites-register', rateLimits.sitesRegister, 3600);
  if (!rateResult.allowed) {
    return {
      error: `Rate limit exceeded. Try again in ${rateResult.retry_after_seconds} seconds.`,
      status: 429,
    };
  }

  // Create service attestation
  const registryUrl = `${dsPublicUrl}/sites-check?domain=${domain}`;
  // ⛔ Over the form without a timestamp, whichever the site signed: it is what
  // every verifier already shipped rebuilds.
  const attestation = await createServiceAttestation(
    buildSiteCanonicalJSON(input.version, input.action, domain),
    dsPrivateKey,
  );

  // Atomically upsert site, insert key history (if new), and set attestation key ID
  const site = await storage.registerSiteAtomic(
    {
      domain,
      registry_url: registryUrl,
      email: email ?? null,
      author_name: authorName ?? null,
      description: null,
      registration_version: input.version,
      registration_payload: {
        version: input.version,
        action: input.action,
        domain,
        ...(input.timestamp !== undefined && { timestamp: input.timestamp }),
        signature: input.signature,
      },
      owner_signature: input.signature,
      service_attestation: attestation,
    },
    publicKey,
    dsKeyId,
    !existing,
  );

  // Emit stream event (fire-and-forget: a failed insert is logged, never fatal)
  const eventType = existing
    ? 'pub.polis.site.reregistered'
    : 'pub.polis.site.registered';
  await emitEvent(storage, eventType, domain, domain, input.signature, {
    domain,
    registry_url: registryUrl,
  });

  return {
    success: true,
    message: existing ? 'Site re-registered' : 'Site registered',
    domain,
    registry_url: site.registry_url,
    created_at: site.created_at,
    service_attestation: site.service_attestation,
  };
}

// ============================================================================
// SITES-UNREGISTER
// ============================================================================

export interface SiteUnregisterInput {
  version: number;
  action: 'unregister';
  domain: string;
  /** ISO 8601 timestamp validated within ±5min of server clock. */
  timestamp: string;
  signature: string;
}

export async function unregisterSite(
  storage: StorageAdapter,
  input: SiteUnregisterInput,
  rateLimits: DomainRateLimits = DEFAULT_CONFIG.domainRateLimits,
): Promise<{ success: true; message: string; domain: string } | { error: string; status: number }> {
  const domain = requireDomain(input);
  if (domain === null) {
    return { error: DOMAIN_REQUIRED, status: 400 };
  }
  // ⛔ The two site requests sign the same fields, so the action is what keeps a
  // signature made for one from being accepted here as the other.
  if (input.action !== 'unregister') {
    return { error: 'action must be "unregister"', status: 400 };
  }

  // Freshness check before sig verify (2026-05-18).
  const tsError = validateSignedRequestTimestamp(input.timestamp);
  if (tsError !== null) {
    return { error: tsError, status: 400 };
  }

  // Check registered
  const existing = await storage.getSiteByDomain(domain);
  if (!existing) {
    return { error: 'Site not registered', status: 404 };
  }

  // Signed before the registration it would undo: a copy of the request that
  // made the site leave last time, or one held up on the way.
  const registeredAt = (existing.registration_payload as { timestamp?: unknown } | null)?.timestamp;
  if (typeof registeredAt === 'string' && Date.parse(input.timestamp) < Date.parse(registeredAt)) {
    return { error: 'The site registered again after this request was signed', status: 409 };
  }

  // Get current key from key history
  const currentKey = await storage.getCurrentKey(domain);
  if (!currentKey) {
    return { error: 'No current key found for domain', status: 500 };
  }

  // Verify signature
  const canonical = buildSiteCanonicalJSON(input.version, input.action, domain, input.timestamp);
  const valid = await verifyEd25519Signature(
    canonical,
    input.signature,
    currentKey.public_key,
  );
  if (!valid) {
    return { error: 'Signature verification failed', status: 401 };
  }

  // Rate limit.
  // ⛔ Counted only now, once the signature has verified: counted earlier, anyone
  // could spend the site's limit with requests it never made.
  const rateResult = await storage.checkRateLimit(domain, 'sites-unregister', rateLimits.sitesUnregister, 3600);
  if (!rateResult.allowed) {
    return {
      error: `Rate limit exceeded. Try again in ${rateResult.retry_after_seconds} seconds.`,
      status: 429,
    };
  }

  // The registration goes: the site leaves the directory and can no longer write.
  // What it published stays, and so does its key history, without which nobody
  // could check that content. Deleting everything is the operator's account deletion.
  await storage.deleteSite(domain);

  return {
    success: true,
    message: 'Site unregistered',
    domain,
  };
}

// ============================================================================
// SITES-CHECK
// ============================================================================

export interface SiteCheckResult {
  is_registered: boolean;
  domain: string;
  registry_url?: string;
  created_at?: string;
  registration_version?: number;
  service_attestation?: string;
  attestation_key_id?: string;
}

export async function checkSite(
  storage: StorageAdapter,
  domain: string,
): Promise<SiteCheckResult> {
  const site = await storage.getSiteByDomain(domain.toLowerCase());
  if (!site) {
    return { is_registered: false, domain: domain.toLowerCase() };
  }

  return {
    is_registered: true,
    domain: site.domain,
    registry_url: site.registry_url,
    created_at: site.created_at,
    registration_version: site.registration_version,
    service_attestation: site.service_attestation,
    attestation_key_id: site.attestation_key_id ?? undefined,
  };
}

// ============================================================================
// SITES-LIST
// ============================================================================

export interface ListSitesInput {
  sort?: string;
  // Accepts a raw query-string value too: the handler is NaN-tolerant and
  // parses strings (see normalization below), so HTTP callers can pass
  // c.req.query('limit') directly without coercing at the boundary.
  limit?: number | string;
  cursor?: string;
  search?: string;
  /**
   * 'listed' (the default): only the sites the operator lists
   * (core/listing.ts). 'all': every registered site.
   */
  listing?: string;
}

export interface ListSitesError {
  error: { code: string; message: string };
  status: number;
}

// Maximum rows per page; honored after clamping. Bigger limits make
// scraping the directory cheap from any one IP, so we cap defensively.
const SITES_LIST_MAX_LIMIT = 100;
const SITES_LIST_DEFAULT_LIMIT = 50;

/**
 * Paginated, sortable, searchable directory of the sites the operator lists
 * (every registered site with listing=all). Backs GET /v1/sites/list. Wraps storage.listSites with input
 * validation (sort/limit/search shape) and a normalized response
 * envelope.
 *
 * Errors return the discriminated union { error, status } shape used
 * elsewhere in this file (registerSite, unregisterSite) so the route
 * layer's `if ('error' in result)` switch works uniformly.
 *
 * Security note: this endpoint is read-only and unauthenticated. The
 * underlying view (ds_sites_with_activity) does NOT include the
 * email column, so even a successful list cannot leak operator
 * email addresses. Caller MAY still want to gate visibility for
 * private deployments — that's an operator-policy concern not
 * addressed here.
 */
export async function listSites(
  storage: StorageAdapter,
  input: ListSitesInput,
): Promise<SiteListResult | ListSitesError> {
  // Validate sort.
  let sort: SiteListSort;
  const rawSort = (input.sort || 'name').toLowerCase();
  if (rawSort === 'name') {
    sort = 'name';
  } else if (rawSort === 'activity') {
    sort = 'activity';
  } else {
    return {
      error: {
        code: 'INVALID_PAYLOAD',
        message: "sort must be 'name' or 'activity'",
      },
      status: 400,
    };
  }

  // Validate limit. NaN-tolerant: missing/garbage → default.
  let limit = SITES_LIST_DEFAULT_LIMIT;
  if (typeof input.limit === 'number' && Number.isFinite(input.limit)) {
    limit = Math.floor(input.limit);
  } else if (typeof input.limit === 'string') {
    const parsed = parseInt(input.limit, 10);
    if (Number.isFinite(parsed)) limit = parsed;
  }
  if (limit < 1) limit = 1;
  if (limit > SITES_LIST_MAX_LIMIT) limit = SITES_LIST_MAX_LIMIT;

  // Search is best-effort. Trim + cap length to avoid pathological
  // LIKE patterns. Empty → no filter (handled in storage layer).
  let search = (input.search || '').trim();
  if (search.length > 100) search = search.slice(0, 100);

  // ⭐ The directory is promotion: by default it shows only the sites the
  // operator lists. The default rules list every site.
  const listing = parseListingParam(input.listing, 'listed');
  if (typeof listing === 'object') {
    return { error: { code: 'INVALID_PAYLOAD', message: listing.error }, status: 400 };
  }

  return await storage.listSites({
    cursor: input.cursor,
    limit,
    sort,
    search,
    ...(listing === 'listed' && { listing: await loadListingFilter(storage) }),
  });
}

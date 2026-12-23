/**
 * Polis Discovery Service - Projection claims
 *
 * GET /v1/projections?source=<domain> | ?display=<https origin> | ?all=1
 *
 * A source site authorises a display origin to show its content with a signed
 * `pub.polis.attestation.projection` record, registered here like any other
 * attestation (and witnessed). This answers the two lookups that record exists
 * for: which display origins has this site authorised, and which sites claim
 * to be displayed at this origin.
 *
 * ⛔ The DS indexes what it witnessed and nothing more. It never fetches the
 * display origin's own half (`/.well-known/polis-projection`): "authorised
 * display" needs both halves, and checking the second is a verifier's job.
 * Evidence, never a gate.
 */

import type { ProjectionClaim, StorageAdapter } from '../storage.ts';

export interface ProjectionsResult {
  projections: ProjectionClaim[];
}

export interface ProjectionsError {
  error: string;
  code: 'INVALID_QUERY';
}

/** A display origin as projection records name one: https, a lower-case host with a dot, nothing after it. */
export function isDisplayOrigin(s: string): boolean {
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return false;
  }
  return u.protocol === 'https:' && u.username === '' && u.password === '' && u.port === '' &&
    u.search === '' && u.hash === '' && u.hostname.includes('.') && s === `https://${u.hostname}`;
}

const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

export async function getProjections(
  storage: StorageAdapter,
  query: { source?: string | null; display?: string | null; all?: string | null },
): Promise<ProjectionsResult | ProjectionsError> {
  const source = query.source?.trim().toLowerCase() || '';
  const display = query.display?.trim() || '';
  const all = query.all === '1' || query.all === 'true';
  if ([source !== '', display !== '', all].filter(Boolean).length !== 1) {
    return { error: 'give exactly one of source=<domain>, display=<https origin> or all=1', code: 'INVALID_QUERY' };
  }
  // Every live claim, newest first (capped): what an instance caches to show
  // sites by their display domains without asking per site.
  if (all) return { projections: await storage.listProjections({ all: true }) };
  if (source !== '') {
    if (!DOMAIN_RE.test(source) || source.length > 253) {
      return { error: 'source must be a domain, e.g. vdibart.polis.pub', code: 'INVALID_QUERY' };
    }
    return { projections: await storage.listProjections({ source }) };
  }
  if (!isDisplayOrigin(display)) {
    return { error: 'display must be an https origin, e.g. https://vdibart.com', code: 'INVALID_QUERY' };
  }
  return { projections: await storage.listProjections({ display }) };
}

/**
 * Polis Discovery Service - Listing (what this service promotes)
 *
 * ⭐ LISTING IS PROMOTION, NOT ADMISSION. Every registered site keeps its
 * registration, its events and its content in this service; listing decides
 * only whether this service PUTS IT FORWARD: in the site directory
 * (GET /v1/sites/list), and in the "all of polis" reads a caller asks for
 * with listing=listed (GET /v1/content, GET /v1/stream) or that this service
 * answers itself (GET /pql/ with the all-polis scope).
 *
 * The decision is the operator's own Layer 3 rules (ds_operator_policies),
 * read with the same parser and the same first-match-wins order as stream
 * ingestion, for one reserved type:
 *
 *   allow pub.polis.listing from all                      list every site (seeded, last)
 *   deny  pub.polis.listing from all at spam.polis.pub    mute this one
 *
 * ⭐ A DS LISTS EVERY SITE BY DEFAULT: the seeded rules end with the catch-all
 * `allow pub.polis.listing from all` (schema/postgres.sql adds it once to a DS
 * that predates it), and a per-site deny mutes one: the admin API places a
 * rule naming a domain FIRST, so it comes before the catch-all
 * (core/handlers/admin.ts, defaultPlacement).
 *
 * ⛔ Without the catch-all, A SITE NO RULE MATCHES IS UNLISTED. That is this
 * type's own fallback, the opposite of ingestion's (an unmatched event is
 * admitted): an operator who removes the catch-all lists only the sites named
 * by `allow pub.polis.listing from all at <domain>` rows. No catch-all deny
 * row is ever needed.
 *
 * ⚠️ Rules whose type covers this one count too: `deny all from all at x`
 * (the admin block-domain row) unlists x if it comes first, and a catch-all
 * `allow all from all` would list every site. `pub.polis.site` does NOT cover
 * it (the type is deliberately outside that prefix, so the seeded
 * `allow pub.polis.site from all` lists nothing).
 */

import type { StorageAdapter } from './storage.ts';
import type { ListingFilter } from './types.ts';
import { isAtOrUnder, matchesType, parseRule, type Policy } from './policy.ts';
import { loadOperatorPolicies } from './stream.ts';

/** The reserved Layer 3 type a listing rule names. */
export const LISTING_TYPE = 'pub.polis.listing';

/**
 * listingFilterFromPolicies turns the operator's rules into the set of
 * listed domains, as one SQL-able filter: `only` (default unlisted, these
 * listed) or `except` (a catch-all allow came first, these unlisted).
 *
 * It is the same decision as evaluate(policies, {type: LISTING_TYPE,
 * actorDomain: d}, {}, 'operator') — listed iff that matches and allows —
 * computed for every domain at once. listing_test.ts holds the two together.
 */
export function listingFilterFromPolicies(policies: Policy[]): ListingFilter {
  const decided = new Map<string, 'allow' | 'deny'>();
  const under: string[] = []; // `at *.<domain>`: only ever a deny
  let fallback: 'allow' | 'deny' = 'deny';
  for (const p of policies) {
    if (!p.active || !p.policy) continue;
    const r = parseRule(p.policy, 'operator');
    if (!r) continue;
    if (r.action !== 'allow' && r.action !== 'deny') continue;
    if (!matchesType(r.type, LISTING_TYPE)) continue;
    // A listing has no target path, and the operator context has no self,
    // following or followers: only `from all` can match.
    if (r.target !== undefined || r.source !== 'all') continue;
    if (r.domain) {
      const d = r.domain.toLowerCase();
      if (r.subdomains) under.push(d);
      else if (!decided.has(d)) decided.set(d, under.some((p) => isAtOrUnder(d, p)) ? 'deny' : r.action);
      continue;
    }
    fallback = r.action; // a catch-all: every domain still undecided
    break;
  }
  const pick = (want: 'allow' | 'deny') =>
    [...decided].filter(([, a]) => a === want).map(([d]) => d).sort();
  if (fallback === 'deny') return { only: pick('allow') };
  if (under.length === 0) return { except: pick('deny') };
  return {
    except: pick('deny'),
    except_under: [...new Set(under)].sort(),
    still_listed: pick('allow').filter((d) => under.some((p) => isAtOrUnder(d, p))),
  };
}

/** Whether one domain is listed under a filter. */
export function isListed(filter: ListingFilter, domain: string): boolean {
  const d = domain.toLowerCase();
  if ('only' in filter) return filter.only.includes(d);
  if (filter.except.includes(d)) return false;
  return !filter.except_under?.some((p) => isAtOrUnder(d, p)) || !!filter.still_listed?.includes(d);
}

/**
 * The listing filter from the operator's current rules (the same 30s cache
 * ingestion reads). ⛔ Fails closed: if the rules cannot be read, nothing is
 * listed.
 */
export async function loadListingFilter(storage: StorageAdapter): Promise<ListingFilter> {
  try {
    return listingFilterFromPolicies(await loadOperatorPolicies(storage));
  } catch {
    return { only: [] };
  }
}

/**
 * parseListingParam reads a request's `listing` parameter: 'listed' or
 * 'all', else the endpoint's default. Anything else is an error string.
 */
export function parseListingParam(
  raw: string | undefined,
  dflt: 'listed' | 'all',
): 'listed' | 'all' | { error: string } {
  const v = (raw ?? '').trim().toLowerCase();
  if (v === '') return dflt;
  if (v === 'listed' || v === 'all') return v;
  return { error: "listing must be 'listed' or 'all'" };
}

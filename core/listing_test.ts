/**
 * Listing: which sites the operator's Layer 3 rules put forward.
 *
 *   deno test core/listing_test.ts
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import { isListed, LISTING_TYPE, listingFilterFromPolicies, parseListingParam } from './listing.ts';
import { evaluate, getDSDefaultPolicies, type Policy } from './policy.ts';

const rows = (...rules: string[]): Policy[] => rules.map((policy) => ({ active: true, policy }));

// The rows a fresh install is seeded with (schema/postgres.sql).
const SEEDED = rows(
  'allow pub.polis.post from all',
  'allow pub.polis.comment from all',
  'allow pub.polis.follow from all',
  'allow pub.polis.site from all',
  'bless pub.polis.comment from self',
  'bless pub.polis.comment from following',
  'bless pub.polis.comment from thread-blessed',
);

Deno.test('listing - the defaults list every site: the seed and the in-memory fallback end with the catch-all allow', () => {
  assertEquals(listingFilterFromPolicies(getDSDefaultPolicies()), { except: [] });
  assertEquals(isListed(listingFilterFromPolicies(getDSDefaultPolicies()), 'anyone.polis.pub'), true);
});

Deno.test('listing - a site no rule names is unlisted when no catch-all allow exists', () => {
  assertEquals(listingFilterFromPolicies(SEEDED), { only: [] });
  assertEquals(listingFilterFromPolicies([]), { only: [] });
  // The seeded `allow pub.polis.site from all` does not cover the listing type.
  assertEquals(isListed(listingFilterFromPolicies(SEEDED), 'anyone.polis.pub'), false);
});

Deno.test('listing - an allow row per site lists it, whenever it was added, case-insensitively', () => {
  const f = listingFilterFromPolicies([
    ...SEEDED,
    ...rows('allow pub.polis.listing from all at Real.polis.pub', 'allow pub.polis.listing from all at solo.example'),
  ]);
  assertEquals(f, { only: ['real.polis.pub', 'solo.example'] });
  assertEquals(isListed(f, 'REAL.POLIS.PUB'), true);
  assertEquals(isListed(f, 'spam.polis.pub'), false);
});

Deno.test('listing - first match wins: a block or deny that comes first unlists; an inactive or foreign rule is ignored', () => {
  const f = listingFilterFromPolicies([
    ...SEEDED,
    ...rows(
      'deny all from all at blocked.polis.pub',
      'deny pub.polis.listing from all at denied.polis.pub',
      'allow pub.polis.listing from all at blocked.polis.pub',
      'allow pub.polis.listing from all at denied.polis.pub',
      'allow pub.polis.listing from following at follow.polis.pub', // never matches here
      'allow pub.polis.listing.extra from all at sub.polis.pub', // a narrower type
      'allow pub.polis.listing from all at ok.polis.pub on /x', // a target never matches
      'deny pub.polis.listing from all at ok.polis.pub',
    ),
    { active: false, policy: 'deny pub.polis.listing from all at good.polis.pub' },
    ...rows('allow pub.polis.listing from all at good.polis.pub'),
  ]);
  assertEquals(f, { only: ['good.polis.pub'] });
});

Deno.test('listing - a catch-all allow lists every site not already denied', () => {
  const f = listingFilterFromPolicies(rows(
    'deny pub.polis.listing from all at spam.polis.pub',
    'allow pub.polis.listing from all',
    'deny pub.polis.listing from all at late.polis.pub', // after the catch-all: never reached
  ));
  assertEquals(f, { except: ['spam.polis.pub'] });
  assertEquals(isListed(f, 'late.polis.pub'), true);
  assertEquals(listingFilterFromPolicies(rows('allow all from all')), { except: [] });
});

// ⭐ The filter is the evaluator's decision, for every domain at once.
Deno.test('listing - the filter agrees with evaluate() for every domain', () => {
  const sets: Policy[][] = [
    SEEDED,
    getDSDefaultPolicies(),
    [...SEEDED, ...rows('allow pub.polis.listing from all at a.example', 'deny all from all at b.example', 'allow pub.polis.listing from all at b.example')],
    rows('deny pub.polis.listing from all at a.example', 'allow all from all', 'deny pub.polis.listing from all at c.example'),
    rows('allow pub.polis.listing from all at x.a.example', 'deny all from all at *.a.example', 'allow pub.polis.listing from all at y.a.example', 'deny pub.polis.listing from all at b.example', 'allow all from all'),
    rows('allow pub.polis.listing from all at x.a.example', 'deny all from all at *.a.example', 'allow pub.polis.listing from all at y.a.example', 'allow pub.polis.listing from all at b.example'),
    rows('allow pub.polis.listing from all at c.example', 'deny all from all', 'allow pub.polis.listing from all at a.example'),
  ];
  for (const policies of sets) {
    const f = listingFilterFromPolicies(policies);
    for (const d of ['a.example', 'b.example', 'c.example', 'd.example', 'x.a.example', 'y.a.example', 'z.a.example', 'aa.example']) {
      const r = evaluate(policies, { type: LISTING_TYPE, actorDomain: d }, {}, 'operator');
      assertEquals(isListed(f, d), r.matched && r.decision === 'allow', `${d} under ${JSON.stringify(policies)}`);
    }
  }
});

Deno.test('listing - the listing parameter is listed or all, else the default; anything else is refused', () => {
  assertEquals(parseListingParam(undefined, 'listed'), 'listed');
  assertEquals(parseListingParam('', 'all'), 'all');
  assertEquals(parseListingParam(' ALL ', 'listed'), 'all');
  assertEquals(parseListingParam('listed', 'all'), 'listed');
  assertEquals(typeof parseListingParam('unlisted', 'listed'), 'object');
});

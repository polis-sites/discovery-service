/**
 * Operator rule order: the admin handlers place each rule, and evaluation
 * (ingestion and listing) reads them in that order, first match winning.
 *
 *   deno test --allow-read core/operator_order_test.ts
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import type { StorageAdapter } from './storage.ts';
import { InMemoryOperatorPolicies } from './testing/operator-policies.ts';
import {
  addOperatorPolicy,
  blockDomain,
  isRefusal,
  removeOperatorPolicy,
  unblockDomain,
  updateOperatorPolicy,
} from './handlers/admin.ts';
import { DS_DEFAULT_OPERATOR_RULES } from './policy.ts';
import { invalidateDSPolicies, isBlocked } from './stream.ts';
import { isListed, listingFilterFromPolicies } from './listing.ts';

/** This service's own address, which no `*.` rule may take in. */
const OWN_HOST = 'ds.polis.pub';

function storage(): { s: StorageAdapter; store: InMemoryOperatorPolicies } {
  const store = new InMemoryOperatorPolicies();
  const s = {
    getOperatorPolicies: () => Promise.resolve(store.ordered()),
    listOperatorPolicies: (o: { limit: number }) => Promise.resolve(store.list(o)),
    addOperatorPolicy: (p: string, r?: string, pl?: Parameters<InMemoryOperatorPolicies['add']>[2]) => Promise.resolve(store.add(p, r, pl)),
    removeOperatorPolicy: (id: number) => Promise.resolve(store.remove(id)),
    removeOperatorPoliciesByRule: (r: string) => Promise.resolve(store.removeByRule(r)),
    updateOperatorPolicy: (id: number, c: Parameters<InMemoryOperatorPolicies['update']>[1]) => Promise.resolve(store.update(id, c)),
  } as unknown as StorageAdapter;
  return { s, store };
}

/** A DS seeded the way schema/postgres.sql seeds a fresh install. */
function seeded() {
  const t = storage();
  for (const rule of DS_DEFAULT_OPERATOR_RULES) t.store.add(rule);
  return t;
}

const rules = (store: InMemoryOperatorPolicies) => store.ordered().map((p) => p.policy);

Deno.test('a domain blocked on a DS seeded with the default allows has its post, comment, follow and site events denied', async () => {
  const { s } = seeded();
  const r = await blockDomain(s, OWN_HOST, 'Evil.Example.com', 'spam');
  assertEquals(isRefusal(r), false);
  invalidateDSPolicies();
  for (const type of [
    'pub.polis.post.published', 'pub.polis.post.updated',
    'pub.polis.comment.published', 'pub.polis.follow.announced',
    'pub.polis.site.registered',
  ]) {
    assertEquals((await isBlocked(s, 'evil.example.com', type)).blocked, true, type);
    assertEquals((await isBlocked(s, 'good.example.com', type)).blocked, false, type);
  }
  invalidateDSPolicies();
});

Deno.test('a pub.polis.listing deny added after the catch-all listing allow takes precedence over it', async () => {
  const { s, store } = seeded();
  // The catch-all goes in as an ordinary row (by hand through the admin API),
  // so it sits after the seed; a per-site deny added later still wins.
  await addOperatorPolicy(s, OWN_HOST, 'allow pub.polis.listing from all');
  assertEquals(isListed(listingFilterFromPolicies(store.ordered()), 'spam.polis.pub'), true);

  const r = await addOperatorPolicy(s, OWN_HOST, 'deny pub.polis.listing from all at spam.polis.pub', 'spam');
  assertEquals(isRefusal(r), false);
  const filter = listingFilterFromPolicies(store.ordered());
  assertEquals(filter, { except: ['spam.polis.pub'] });
  assertEquals(isListed(filter, 'alice.polis.pub'), true);
  assertEquals(rules(store)[0], 'deny pub.polis.listing from all at spam.polis.pub');
});

Deno.test('a mute wins over an earlier allow for the same site: the newest decision about a site goes first', async () => {
  const { s, store } = seeded();
  await addOperatorPolicy(s, OWN_HOST, 'allow pub.polis.listing from all at x.polis.pub');
  assertEquals(isListed(listingFilterFromPolicies(store.ordered()), 'x.polis.pub'), true);
  await addOperatorPolicy(s, OWN_HOST, 'deny pub.polis.listing from all at x.polis.pub', 'spam');
  assertEquals(isListed(listingFilterFromPolicies(store.ordered()), 'x.polis.pub'), false);
});

Deno.test('default placement: a rule naming a domain goes first, any other rule last', async () => {
  const { s, store } = storage();
  await addOperatorPolicy(s, OWN_HOST, 'allow pub.polis.post from all');
  await addOperatorPolicy(s, OWN_HOST, 'deny pub.polis.post from all at a.example');
  await addOperatorPolicy(s, OWN_HOST, 'deny pub.polis.dm from all');
  await blockDomain(s, OWN_HOST, 'b.example');
  assertEquals(rules(store), [
    'deny all from all at b.example',
    'deny pub.polis.post from all at a.example',
    'allow pub.polis.post from all',
    'deny pub.polis.dm from all',
  ]);
});

Deno.test('an operator sets the order: position first or last, or before an id, on add and on PATCH', async () => {
  const { s, store } = storage();
  const a = await addOperatorPolicy(s, OWN_HOST, 'allow pub.polis.post from all');
  const b = await addOperatorPolicy(s, OWN_HOST, 'allow pub.polis.comment from all');
  if (isRefusal(a) || isRefusal(b)) throw new Error('setup');

  await addOperatorPolicy(s, OWN_HOST, 'deny pub.polis.post from all', undefined, { position: 'first' });
  await addOperatorPolicy(s, OWN_HOST, 'deny pub.polis.follow from all', undefined, { before: b.id });
  await addOperatorPolicy(s, OWN_HOST, 'allow pub.polis.tag from all at t.example', undefined, { position: 'last' });
  assertEquals(rules(store), [
    'deny pub.polis.post from all',
    'allow pub.polis.post from all',
    'deny pub.polis.follow from all',
    'allow pub.polis.comment from all',
    'allow pub.polis.tag from all at t.example',
  ]);

  assertEquals(isRefusal(await updateOperatorPolicy(s, OWN_HOST, b.id, { position: 'first' })), false);
  assertEquals(rules(store)[0], 'allow pub.polis.comment from all');
  assertEquals(isRefusal(await updateOperatorPolicy(s, OWN_HOST, b.id, { before: a.id })), false);
  assertEquals(rules(store).slice(0, 3), ['deny pub.polis.post from all', 'allow pub.polis.comment from all', 'allow pub.polis.post from all']);
  assertEquals(isRefusal(await updateOperatorPolicy(s, OWN_HOST, b.id, { position: 'last' })), false);
  assertEquals(rules(store).at(-1), 'allow pub.polis.comment from all');
});

Deno.test('placement refusals: both position and before, a bad position, a before that names no row', async () => {
  const { s, store } = storage();
  const a = await addOperatorPolicy(s, OWN_HOST, 'allow pub.polis.post from all');
  if (isRefusal(a)) throw new Error('setup');
  const cases: Array<[Record<string, unknown>, 400 | 404]> = [
    [{ position: 'first', before: a.id }, 400],
    [{ position: 'top' }, 400],
    [{ before: 'x' }, 400],
    [{ before: 999 }, 404],
  ];
  for (const [placement, status] of cases) {
    const r = await addOperatorPolicy(s, OWN_HOST, 'deny pub.polis.post from all', undefined, placement);
    assertEquals(isRefusal(r) && r.status, status, JSON.stringify(placement));
    const u = await updateOperatorPolicy(s, OWN_HOST, a.id, placement);
    assertEquals(isRefusal(u) && u.status, status, JSON.stringify(placement));
  }
  assertEquals(rules(store), ['allow pub.polis.post from all']);
});

Deno.test('every stored rule is parsed with the operator parser: an invalid rule is refused on add, PATCH and block', async () => {
  const { s, store } = storage();
  const a = await addOperatorPolicy(s, OWN_HOST, 'allow pub.polis.listing from all at a.example');
  assertEquals(isRefusal(a), false, 'an operator allow is valid (the tenant parser refuses it)');
  if (isRefusal(a)) return;
  for (const bad of ['', 'allow', 'emit pub.polis.post from all', 'bless pub.polis.post from all', 'deny pub.polis.post from all at x y']) {
    assertEquals(isRefusal(await addOperatorPolicy(s, OWN_HOST, bad)) , true, bad);
    const u = await updateOperatorPolicy(s, OWN_HOST, a.id, { policy: bad });
    assertEquals(isRefusal(u) && u.status, 400, bad);
  }
  for (const bad of [undefined, '', ' ', 'not a domain', 'evil', 'a.example at b.example']) {
    const r = await blockDomain(s, OWN_HOST, bad);
    assertEquals(isRefusal(r) && r.status, 400, String(bad));
  }
  assertEquals(rules(store), ['allow pub.polis.listing from all at a.example']);
});

Deno.test('PATCH, DELETE and unblock on a row that does not exist answer not found and change nothing', async () => {
  const { s, store } = storage();
  await addOperatorPolicy(s, OWN_HOST, 'allow pub.polis.post from all');
  const before = JSON.stringify(store.ordered());
  const patch = await updateOperatorPolicy(s, OWN_HOST, 42, { active: false });
  assertEquals(isRefusal(patch) && [patch.status, patch.outcome], [404, 'not_found']);
  const del = await removeOperatorPolicy(s, 42);
  assertEquals(isRefusal(del) && [del.status, del.outcome], [404, 'not_found']);
  const unblock = await unblockDomain(s, 'never.example');
  assertEquals(isRefusal(unblock) && unblock.status, 404);
  assertEquals(JSON.stringify(store.ordered()), before);
});

Deno.test('a domain blocked with its subdomains - it and every name under it are denied, a lookalike is not', async () => {
  const { s, store } = seeded();
  const r = await blockDomain(s, OWN_HOST, 'Spam.Example.com', 'flood', true);
  assertEquals(isRefusal(r), false);
  assertEquals(rules(store)[0], 'deny all from all at *.spam.example.com');
  invalidateDSPolicies();
  for (const [domain, blocked] of [
    ['spam.example.com', true],
    ['a.spam.example.com', true],
    ['A.B.SPAM.example.com', true],
    ['notspam.example.com', false],
    ['example.com', false],
    ['spam.example.com.other.org', false],
  ] as const) {
    assertEquals((await isBlocked(s, domain, 'pub.polis.post')).blocked, blocked, domain);
  }
  invalidateDSPolicies();
});

Deno.test('a block on one name is that name only', async () => {
  const { s } = seeded();
  await blockDomain(s, OWN_HOST, 'spam.example.com');
  invalidateDSPolicies();
  assertEquals((await isBlocked(s, 'spam.example.com', 'pub.polis.post')).blocked, true);
  assertEquals((await isBlocked(s, 'a.spam.example.com', 'pub.polis.post')).blocked, false);
  invalidateDSPolicies();
});

Deno.test('a subdomain rule that would cover the sites hosted beside this service is refused, however it is written', async () => {
  const { s, store } = seeded();
  const one = await addOperatorPolicy(s, OWN_HOST, 'deny pub.polis.tag from all at a.example.com');
  const before = rules(store);
  assertEquals(isRefusal(await blockDomain(s, OWN_HOST, 'polis.pub', 'oops', true)), true);
  assertEquals(isRefusal(await blockDomain(s, OWN_HOST, 'ds.polis.pub', 'oops', true)), true);
  for (const bad of [
    'deny all from all at *.polis.pub',
    'deny all from all at *.POLIS.pub',
    'deny pub.polis.post from all at *.polis.pub',
    'deny all from all at *.pub', // a whole ending
    'deny all from all at *.com',
    'deny all from all at *',
    'deny all from all at a.*.example.com',
    'allow all from all at *.example.com', // only a deny may cover subdomains
  ]) {
    assertEquals(isRefusal(await addOperatorPolicy(s, OWN_HOST, bad)), true, bad);
    if (!isRefusal(one)) assertEquals(isRefusal(await updateOperatorPolicy(s, OWN_HOST, one.id, { policy: bad })), true, bad);
  }
  assertEquals(rules(store), before);
  // One tenant, by name, is still the operator's to block, and so is what is under it.
  assertEquals(isRefusal(await blockDomain(s, OWN_HOST, 'spam.polis.pub')), false);
  assertEquals(isRefusal(await blockDomain(s, OWN_HOST, 'spam.polis.pub', 'x', true)), false);
});

Deno.test('unblocking removes the form asked for, and says when the other still holds', async () => {
  const { s, store } = seeded();
  await blockDomain(s, OWN_HOST, 'spam.example.com');
  await blockDomain(s, OWN_HOST, 'spam.example.com', 'flood', true);
  const one = await unblockDomain(s, 'spam.example.com');
  assertEquals('message' in one && one.message.includes('still blocks it: deny all from all at *.spam.example.com'), true);
  const both = await unblockDomain(s, 'spam.example.com', true);
  assertEquals('message' in both && both.message, 'Domain *.spam.example.com unblocked');
  assertEquals(rules(store), [...DS_DEFAULT_OPERATOR_RULES]);
});

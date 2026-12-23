/**
 * Who may change which key a site holds, and that it holds one at a time. Real signatures, a real Postgres.
 *
 *   deno test --allow-read --allow-net --allow-env --allow-write server/src/one-current-key_test.ts
 */

import { assert, assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { ed25519 } from 'https://esm.sh/@noble/curves@1.4.0/ed25519';

import { DEFAULT_CONFIG } from '../../core/config.ts';
import { announceBranch, buildSiteBranchedCanonicalJSON } from '../../core/handlers/branch.ts';
import { registerContent } from '../../core/handlers/content.ts';
import { buildKeyRotationCanonicalJSON, rotateKey } from '../../core/handlers/keys.ts';
import { updateRelationship } from '../../core/handlers/relationships.ts';
import { registerSite, unregisterSite } from '../../core/handlers/sites.ts';
import { queryStream } from '../../core/handlers/stream.ts';
import { setOutboundStub } from '../../core/outbound.ts';
import { getDSDefaultPolicies } from '../../core/policy.ts';
import { invalidateDSPolicies, setDSPolicies } from '../../core/stream.ts';
import {
  buildRelationshipCanonicalJSON,
  buildSiteCanonicalJSON,
  clearWellKnownCache,
  contentRegisterCanonical,
  createServiceAttestation,
  isValidHttpsUrl,
} from '../../core/validation.ts';
import { setWakeEnabled } from '../../core/wake.ts';
import { openTestDatabase, type TestDatabase } from './testing/pglite.ts';

// deno-lint-ignore no-explicit-any
type Any = any;
type Key = { priv: string; pub: string };

const ALICE = 'alice.example.org';
const NEW_HOME = 'alice-new.example.org';

function newKey(): Key {
  const priv = ed25519.utils.randomPrivateKey();
  const b64 = (bytes: ArrayLike<number>) => btoa(String.fromCharCode(...Array.from(bytes)));
  return {
    priv: b64(priv),
    pub: `ssh-ed25519 ${b64([0, 0, 0, 11, ...new TextEncoder().encode('ssh-ed25519'), 0, 0, 0, 32, ...ed25519.getPublicKey(priv)])}`,
  };
}

let tick = 0;
/** A time a minute ago, each call a little later than the last. */
const at = () => new Date(Date.now() - 60_000 + ++tick * 5).toISOString();

const ds = newKey();
const published: Record<string, Key> = {};

async function withDatabase(fn: (db: TestDatabase) => Promise<void>): Promise<void> {
  const db = await openTestDatabase();
  setWakeEnabled(false);
  setDSPolicies(getDSDefaultPolicies());
  clearWellKnownCache();
  setOutboundStub((u) => Promise.resolve(new Response(JSON.stringify({ public_key: published[new URL(u).hostname]?.pub }))));
  try {
    await fn(db);
  } finally {
    setOutboundStub(null);
    invalidateDSPolicies();
    clearWellKnownCache();
    await db.close();
  }
}

async function site(db: TestDatabase, action: 'register' | 'unregister', domain: string, key: Key, timestamp = at()): Promise<Any> {
  const signature = await createServiceAttestation(buildSiteCanonicalJSON(1, action, domain, timestamp), key.priv);
  const body = { version: 1, action, domain, timestamp, signature } as Any;
  if (action === 'unregister') return await unregisterSite(db.storage, body);
  published[domain] = key;
  clearWellKnownCache();
  return await registerSite(db.storage, body, ds.priv, 'https://ds.test');
}

async function rotation(domain: string, from: Key, to: Key, timestamp = at()) {
  const transition_sig = await createServiceAttestation(buildKeyRotationCanonicalJSON(domain, from.pub, to.pub, timestamp), from.priv);
  return { domain, old_key: from.pub, new_key: to.pub, timestamp, transition_sig };
}

async function branch(db: TestDatabase, domain: string, key: Key, handover: Awaited<ReturnType<typeof rotation>>): Promise<Any> {
  const { domain: source_domain, ...h } = handover;
  const timestamp = at();
  const signature = await createServiceAttestation(buildSiteBranchedCanonicalJSON(domain, source_domain, h.transition_sig, timestamp), key.priv);
  return await announceBranch(db.storage, { domain, source_domain, handover: h, timestamp, signature } as Any);
}

const openKeys = async (db: TestDatabase, domain: string) =>
  (await db.query<{ public_key: string }>(`SELECT public_key FROM ds_key_history WHERE domain = '${domain}' AND valid_until IS NULL ORDER BY id`))
    .map((r) => r.public_key);

/** As though the site had been here a month, so a handover dated now falls in its key's time. */
const longHere = (db: TestDatabase, domain: string) =>
  db.query(`UPDATE ds_key_history SET valid_from = NOW() - INTERVAL '30 days' WHERE domain = '${domain}'`);

Deno.test('a branch handover read off the public stream is refused as a rotation of the source', async () => {
  await withDatabase(async (db) => {
    const alice = newKey(), moved = newKey();
    await site(db, 'register', ALICE, alice);
    await longHere(db, ALICE);
    const handover = await rotation(ALICE, alice, moved);
    await site(db, 'register', NEW_HOME, moved);

    assertEquals((await rotateKey(db.storage, handover) as Any).status, 409, 'before it is announced');
    assertEquals((await branch(db, NEW_HOME, moved, handover)).error, undefined, 'the branch itself is still announced');

    const { events } = await queryStream(db.storage, { since: '0', limit: 100, types: ['pub.polis.site.branched'] } as Any, { authenticated: false } as Any);
    const p = events[0].payload as Any;
    const r = await rotateKey(db.storage, {
      domain: p.source_domain, old_key: p.source_key, new_key: p.new_key, timestamp: p.handover_valid_from, transition_sig: p.transition_sig,
    }) as Any;
    assertEquals(r.status, 409, JSON.stringify(r));
    assertEquals(await openKeys(db, ALICE), [alice.pub]);

    // The site itself still rotates, and still leaves.
    const next = newKey();
    assertEquals((await rotateKey(db.storage, await rotation(ALICE, alice, next)) as Any).success, true);
    assertEquals((await site(db, 'unregister', ALICE, next)).success, true);
  });
});

Deno.test('a branch that has left still keeps its key from being made the source\'s', async () => {
  await withDatabase(async (db) => {
    const alice = newKey(), moved = newKey();
    await site(db, 'register', ALICE, alice);
    const handover = await rotation(ALICE, alice, moved);
    await site(db, 'register', NEW_HOME, moved);
    await site(db, 'unregister', NEW_HOME, moved);
    assertEquals((await rotateKey(db.storage, handover) as Any).status, 409);
  });
});

Deno.test('a branch key published with a comment or odd spacing is still known as the branch\'s', async () => {
  for (const write of [(k: string) => `${k} me@laptop`, (k: string) => k.replace(' ', '  '), (k: string) => k.replace(' ', '\t'), (k: string) => ` ${k}\n`]) {
    await withDatabase(async (db) => {
      const alice = newKey(), moved = newKey();
      await site(db, 'register', ALICE, alice);
      const handover = await rotation(ALICE, alice, moved);
      assertEquals((await site(db, 'register', NEW_HOME, { ...moved, pub: write(moved.pub) })).success, true);
      assertEquals((await rotateKey(db.storage, handover) as Any).status, 409, JSON.stringify(write('ssh-ed25519 K')));
    });
  }
});

Deno.test('a rotation sent twice is answered alike when the first used the hour\'s last', async () => {
  await withDatabase(async (db) => {
    const k1 = newKey(), k2 = newKey();
    await site(db, 'register', ALICE, k1);
    const same = await rotation(ALICE, k1, k2);
    const limits = { ...DEFAULT_CONFIG.domainRateLimits, sitesRegister: 1 };
    const twice = await Promise.all([rotateKey(db.storage, same, limits), rotateKey(db.storage, same, limits)]) as Any[];
    assertEquals(twice.map((r) => r.success), [true, true], JSON.stringify(twice));
    assertEquals((await rotateKey(db.storage, await rotation(ALICE, k2, newKey()), limits) as Any).status, 429);
  });
});

Deno.test('a registration whose key or version the database should not hold is refused', async () => {
  await withDatabase(async (db) => {
    const k = newKey();
    for (const comment of ['x'.repeat(30_000), 'a\0b', 'a\ud800b']) {
      assert((await site(db, 'register', ALICE, { ...k, pub: `${k.pub} ${comment}` })).error !== undefined, comment.slice(0, 5));
    }
    for (const version of [2 ** 31, 1e300, 1.5]) {
      assertEquals((await registerSite(db.storage, { version, action: 'register', domain: ALICE, timestamp: at(), signature: 'x' } as Any, ds.priv, 'https://ds.test') as Any).status, 400);
    }
    assertEquals(await openKeys(db, ALICE), []);
  });
});

Deno.test('rotations sent at once leave one current key', async () => {
  await withDatabase(async (db) => {
    const k1 = newKey(), k2 = newKey(), k3 = newKey();
    await site(db, 'register', ALICE, k1);
    const same = await rotation(ALICE, k1, k2);
    const twice = await Promise.all([rotateKey(db.storage, same), rotateKey(db.storage, same)]) as Any[];
    // Both are told the truth: refused, a client would delete the key the DS now holds.
    assertEquals(twice.map((r) => r.success), [true, true], JSON.stringify(twice));
    assertEquals(twice[0], twice[1]);
    assertEquals(await openKeys(db, ALICE), [k2.pub]);
    const events = await db.query(`SELECT id FROM ds_events WHERE type = 'pub.polis.site.key_rotated'`);
    assertEquals(events.length, 1, 'one rotation, one event');

    // The same again later is still answered; another key, or another signature, is not.
    assertEquals(await rotateKey(db.storage, same), twice[0]);
    assertEquals((await rotateKey(db.storage, await rotation(ALICE, k1, k3)) as Any).status, 409);
    assertEquals((await rotateKey(db.storage, await rotation(ALICE, k1, k2)) as Any).status, 409);

    assertEquals((await rotateKey(db.storage, await rotation(ALICE, k2, k3)) as Any).success, true);
    assertEquals((await site(db, 'unregister', ALICE, k2)).status, 401, 'a retired key acts for nobody');
  });
});

Deno.test('a database holding two current keys for a site is repaired at boot, the newest kept', async () => {
  await withDatabase(async (db) => {
    const k1 = newKey(), k2 = newKey();
    await site(db, 'register', ALICE, k1);
    await db.query('DROP INDEX uq_ds_key_history_one_open');
    await db.storage.insertKeyHistory(ALICE, k2.pub, new Date(), null);
    assertEquals((await openKeys(db, ALICE)).length, 2);
    await db.migrate();
    assertEquals(await openKeys(db, ALICE), [k2.pub]);
    let refused = false;
    await db.storage.insertKeyHistory(ALICE, k1.pub, new Date(), null).catch(() => refused = true);
    assert(refused, 'a second open row was taken');
  });
});

Deno.test('a new key must be an Ed25519 public key', async () => {
  await withDatabase(async (db) => {
    const k = newKey();
    await site(db, 'register', ALICE, k);
    for (const pub of ['not a key', 'ssh-ed25519 KEY', `${newKey().pub} ${'x'.repeat(30_000)}`]) {
      assertEquals((await rotateKey(db.storage, await rotation(ALICE, k, { priv: '', pub })) as Any).status, 400, pub.slice(0, 40));
    }
    assertEquals(await openKeys(db, ALICE), [k.pub]);
  });
});

Deno.test('an unregister sent again does not remove a site that came back', async () => {
  await withDatabase(async (db) => {
    const k = newKey();
    await site(db, 'register', ALICE, k);
    const signedAt = at();
    assertEquals((await site(db, 'unregister', ALICE, k, signedAt)).success, true);
    assertEquals((await site(db, 'register', ALICE, k)).success, true);
    assertEquals((await site(db, 'unregister', ALICE, k, signedAt)).status, 409);
    assertEquals((await site(db, 'unregister', ALICE, k)).success, true, 'a new request still works');
  });
});

Deno.test('a domain that came back under a new key can announce that it is a branch', async () => {
  await withDatabase(async (db) => {
    const alice = newKey(), before = newKey(), moved = newKey();
    await site(db, 'register', ALICE, alice);
    await longHere(db, ALICE);
    await site(db, 'register', NEW_HOME, before);
    await site(db, 'unregister', NEW_HOME, before);
    const handover = await rotation(ALICE, alice, moved);
    await site(db, 'register', NEW_HOME, moved);
    const r = await branch(db, NEW_HOME, moved, handover);
    assertEquals(r.success, true, JSON.stringify(r));
  });
});

Deno.test('a comment registered again while its denial is being recorded stays denied', async () => {
  await withDatabase(async (db) => {
    const alice = newKey(), bob = newKey(), BOB = 'bob.example.org';
    await site(db, 'register', ALICE, alice);
    await site(db, 'register', BOB, bob);
    const post = `https://${ALICE}/posts/one.md`, url = `https://${BOB}/comments/one.md`, type = 'pub.polis.comment.blessing';
    const send = async (v: string) => {
      const base = { type: 'pub.polis.comment', url, version: `sha256:${v.repeat(64)}`, author: BOB, metadata: { in_reply_to: post, root_post: post, timestamp: at() } };
      const timestamp = at();
      const signature = await createServiceAttestation(JSON.stringify(contentRegisterCanonical(base as Any, null, timestamp)), bob.priv);
      return await registerContent(db.storage, { ...base, timestamp, signature } as Any, undefined, ds.priv, 'ds-test', 'https://ds.test') as Any;
    };
    assertEquals((await send('a')).relationship_status, 'pending');

    // The denial lands after the registration has read the state, before it writes.
    const storage = db.storage as Any, write = storage.upsertRelationship.bind(storage);
    storage.upsertRelationship = async (rel: Any) => {
      const timestamp = at();
      const signature = await createServiceAttestation(buildRelationshipCanonicalJSON(type, url, post, 'deny', timestamp), alice.priv);
      assertEquals((await updateRelationship(db.storage, { type, source_url: url, target_url: post, action: 'deny', timestamp, signature } as Any) as Any).error, undefined);
      return await write(rel);
    };
    assertEquals((await send('b')).relationship_status, 'denied');
    assertEquals((await db.storage.getRelationship(type, url, post))?.status, 'denied');
  });
});

Deno.test('an address whose host is not written plainly is refused', () => {
  for (const bad of ['https:alice.example.org/x.md', 'https:/alice.example.org/x.md', 'https://alice%2eexample%2eorg/x.md', 'https://alice.example.org@other.example.net/x.md',
    'https://alice\u3002example\u3002org/x.md', 'https://\uff41lice.example.org/x.md', 'https://al\u00adice.example.org/x.md', 'https://\u212aate.example.org/x.md']) {
    assert(!isValidHttpsUrl(bad), bad);
  }
  for (const good of ['https://alice.example.org/x.md', 'HTTPS://alice.example.org', 'https://alice.example.org/@bob/50%25?a=b@c', 'https://alice.example.org?x=1', 'https://Alice.Example.org:8443/x.md', 'https://xn--mnchen-3ya.de/x.md', 'https://alice.example.org/caf\u00e9.md']) {
    assert(isValidHttpsUrl(good), good);
  }
});

Deno.test('a directory cursor holding anything but a cursor starts at the beginning', async () => {
  await withDatabase(async (db) => {
    await site(db, 'register', ALICE, newKey());
    const cursor = (v: unknown) => btoa(JSON.stringify(v));
    for (const [sort, c] of [
      ['activity', { snapshot: 'garbage', domain: 'x' }],
      ['activity', { snapshot: '2026-01-01', last_active: 'nope', domain: 'x' }],
      ['name', { name: {}, domain: '\0' }],
    ] as const) {
      const r = await db.storage.listSites({ sort, limit: 10, cursor: cursor(c) } as Any) as Any;
      assertEquals(r.rows.length, 1, JSON.stringify(c));
    }
  });
});

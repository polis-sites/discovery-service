/**
 * A registration sent again can't undo what its author did since.
 *
 * A registration's signature is not a secret: the stream published it for months, and anything a client sends
 * can be kept. These tests play the stranger who holds one, against a real Postgres, and check that content its
 * author removed stays removed, an older version stays replaced, and a site that left stays gone; and that the
 * author's own next act, and a client's retry of a lost answer, still work.
 *
 *   deno test --allow-read --allow-net --allow-env --allow-write server/src/registration-replay_test.ts
 */

import { setOutboundStub } from '../../core/outbound.ts';
import { assert, assertEquals, assertStringIncludes } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { ed25519 } from 'https://esm.sh/@noble/curves@1.4.0/ed25519';

import { registerContent, unpublishContent, unregisterContent } from '../../core/handlers/content.ts';
import { announceBranch } from '../../core/handlers/branch.ts';
import { rotateKey } from '../../core/handlers/keys.ts';
import { registerSite, unregisterSite } from '../../core/handlers/sites.ts';
import { publishToStream, queryStream, queryStreamBatch, queryStreamUnified } from '../../core/handlers/stream.ts';
import { getDSDefaultPolicies } from '../../core/policy.ts';
import {
  invalidateDSPolicies,
  REGISTRATION_SIGNED_EVENTS,
  REQUEST_SIGNED_EVENTS,
  setDSPolicies,
} from '../../core/stream.ts';
import {
  authenticateGetRequest,
  buildContentUnregisterCanonicalJSON,
  buildSiteCanonicalJSON,
  buildStreamCanonicalJSON,
  clearWellKnownCache,
  contentRegisterCanonical,
  createServiceAttestation,
  sameSignature,
  verifyEd25519Signature,
} from '../../core/validation.ts';
import { setWakeEnabled } from '../../core/wake.ts';
import { openTestDatabase, type TestDatabase } from './testing/pglite.ts';

function generateKey() {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  return {
    priv: btoa(String.fromCharCode(...priv)),
    pub: `ssh-ed25519 ${btoa(String.fromCharCode(
      0, 0, 0, 11, ...new TextEncoder().encode('ssh-ed25519'),
      0, 0, 0, 32, ...pub,
    ))}`,
  };
}

const ALICE = 'alice.example.org';
const BOB = 'bob.example.org';
const anonymous = { authenticated: false } as Parameters<typeof queryStream>[2];

// deno-lint-ignore no-explicit-any
type Any = any;

interface World {
  db: TestDatabase;
  alice: ReturnType<typeof generateKey>;
  ds: ReturnType<typeof generateKey>;
}

async function withWorld(fn: (w: World) => Promise<void>): Promise<void> {
  const db = await openTestDatabase();
  const w: World = { db, alice: generateKey(), ds: generateKey() };
  clearWellKnownCache();
  setWakeEnabled(false);
  setDSPolicies(getDSDefaultPolicies());
  setOutboundStub(() =>
    Promise.resolve(
      new Response(JSON.stringify({ public_key: w.alice.pub, author_name: 'Alice', email: 'alice@example.org' }), { status: 200 }),
    ));
  try {
    await fn(w);
  } finally {
    setOutboundStub(null);
    setWakeEnabled(true);
    invalidateDSPolicies();
    clearWellKnownCache();
    await db.close();
  }
}

async function addSites(w: World): Promise<void> {
  for (const d of [ALICE, BOB]) {
    await w.db.exec(`
      INSERT INTO ds_registered_sites (domain, registry_url, registration_version, registration_payload, owner_signature, service_attestation)
      VALUES ('${d}', 'https://ds.test/${d}', 1, '{}', 'sig', 'att');
      INSERT INTO ds_key_history (domain, public_key, valid_from) VALUES ('${d}', '${w.alice.pub}', NOW() - INTERVAL '1 minute');
    `);
  }
}

/** Times that step forward, so no two acts of a test are signed at the same moment. */
let tick = 0;
const at = () => new Date(Date.now() - 60_000 + ++tick * 10).toISOString();

const POST = `https://${ALICE}/posts/one.md`;
const KINDS: Record<string, { url: string; metadata: () => Record<string, unknown> }> = {
  'pub.polis.post': {
    url: POST,
    metadata: () => ({ title: 'One', published_at: '2026-12-01T00:00:00Z', last_updated_at: at() }),
  },
  'pub.polis.comment': {
    url: `https://${ALICE}/comments/one.md`,
    metadata: () => ({ in_reply_to: `https://${BOB}/posts/p.md`, root_post: `https://${BOB}/posts/p.md`, timestamp: '2026-12-01T00:00:00Z' }),
  },
  'pub.polis.tag': {
    url: `https://${ALICE}/tags/reading/one.md`,
    metadata: () => ({ tag: 'reading', target: POST }),
  },
  'pub.polis.attestation': {
    url: `https://${ALICE}/attestations/one.json`,
    metadata: () => ({
      predicate: 'org.example.met', subject: `https://${BOB}`, subject_type: 'site', issued: '2026-12-01T00:00:00Z',
      issuer: ALICE,
    }),
  },
};

async function registration(w: World, type: string, form: 'timed' | 'untimed', version = 'a'): Promise<Any> {
  const base = { type, url: KINDS[type].url, version: `sha256:${version.repeat(64)}`, author: ALICE, metadata: KINDS[type].metadata() };
  const timestamp = form === 'timed' ? at() : undefined;
  const signature = await createServiceAttestation(JSON.stringify(contentRegisterCanonical(base, null, timestamp)), w.alice.priv);
  return { ...base, ...(timestamp && { timestamp }), signature };
}

async function removal(w: World, type: string): Promise<Any> {
  const { url } = KINDS[type];
  const timestamp = at();
  return { type, url, timestamp, signature: await createServiceAttestation(buildContentUnregisterCanonicalJSON(type, url, timestamp), w.alice.priv) };
}

const register = (w: World, body: Any): Promise<Any> =>
  registerContent(w.db.storage, structuredClone(body), undefined, w.ds.priv, 'ds-test', 'https://ds.test');
const remove = async (w: World, type: string): Promise<Any> =>
  await (type === 'pub.polis.tag' ? unregisterContent : unpublishContent)(w.db.storage, await removal(w, type));

async function row(w: World, type: string): Promise<{ status: string; version: string }> {
  return (await w.db.query<{ status: string; version: string }>(
    `SELECT status, version FROM ds_content_metadata WHERE type = '${type}' AND url = '${KINDS[type].url}'`,
  ))[0];
}
const eventCount = async (w: World): Promise<number> =>
  (await w.db.query<{ n: number }>('SELECT count(*)::int AS n FROM ds_events'))[0].n;
const counted = async (w: World, counter: string): Promise<number> =>
  (await w.db.query<{ n: number }>(
    `SELECT COALESCE(SUM(request_count), 0)::int AS n FROM admin_rate_limits WHERE domain = '${ALICE}' AND endpoint = '${counter}'`,
  ))[0].n;

/** The same 64 signature bytes in another wrapping: it verifies, and no comparison of texts would match it. */
function rewrapped(signature: string): string {
  const b64 = signature.replace(/-----[A-Z ]+-----/g, '').replace(/\s/g, '');
  return `-----BEGIN SSH SIGNATURE-----\n\n${b64.replace(/(.{40})/g, '$1\n')}\n-----END SSH SIGNATURE-----\n`;
}

async function refusedUnchanged(w: World, type: string, body: Any, what: string): Promise<void> {
  const before = { row: await row(w, type), events: await eventCount(w), spent: await counted(w, 'content-register') };
  const r = await register(w, body);
  assertEquals(r.status, 409, `${what}: ${JSON.stringify(r)}`);
  assertEquals(
    { row: await row(w, type), events: await eventCount(w), spent: await counted(w, 'content-register') }, before,
    `${what}: a refused replay changed something, or spent the site's limit`,
  );
}

for (const type of Object.keys(KINDS)) {
  for (const form of ['untimed', 'timed'] as const) {
    Deno.test(`${type}, ${form} - a replayed registration can't undo a later act`, async () => {
      await withWorld(async (w) => {
        await addSites(w);
        const first = await registration(w, type, form, 'a');
        assertEquals((await register(w, first)).error, undefined);
        const second = await registration(w, type, form, 'b');
        assertEquals((await register(w, second)).error, undefined, 'the author may register a new version');
        await refusedUnchanged(w, type, first, 'the older version');
        await refusedUnchanged(w, type, { ...first, signature: rewrapped(first.signature) }, 'the older version, re-wrapped');
        assertEquals((await row(w, type)).version, second.version);

        if (type === 'pub.polis.attestation') return; // retracted by another attestation, never removed
        assertEquals((await remove(w, type)).error, undefined);
        for (const [what, body] of Object.entries({ 'the newest version': second, 'the first version': first })) {
          await refusedUnchanged(w, type, body, `${what} after the removal`);
        }
        await refusedUnchanged(w, type, { ...second, signature: rewrapped(second.signature) }, 'the newest, re-wrapped, after the removal');

        // The author's own next act still works.
        const again = await register(w, await registration(w, type, 'timed', 'b'));
        assertEquals(again.error, undefined);
        assertEquals((await row(w, type)).status, 'active');
      });
    });
  }
}

Deno.test('a signature taken from the stream archive is recognised as used', async () => {
  await withWorld(async (w) => {
    await addSites(w);
    const type = 'pub.polis.comment';
    const first = await registration(w, type, 'untimed', 'a');
    await register(w, first);
    await register(w, await registration(w, type, 'untimed', 'b'));
    await w.db.exec(`UPDATE ds_events SET created_at = NOW() - INTERVAL '100 days'; SELECT archive_events(90);`);
    assertEquals(await eventCount(w), 0);
    await refusedUnchanged(w, type, first, 'the older version, archived');
  });
});

Deno.test('a registration is refused five minutes after it was signed', async () => {
  await withWorld(async (w) => {
    await addSites(w);
    const old = new Date(Date.now() - 6 * 60_000).toISOString();
    for (const type of Object.keys(KINDS)) {
      const base = { type, url: KINDS[type].url, version: `sha256:${'a'.repeat(64)}`, author: ALICE, metadata: KINDS[type].metadata() };
      const timed = { ...base, timestamp: old, signature: await createServiceAttestation(JSON.stringify(contentRegisterCanonical(base, null, old)), w.alice.priv) };
      const r = await register(w, timed);
      assertEquals(r.status, 400, type);
      assertStringIncludes(r.error, 'too old');
    }
    // A post in the older form signs its time in metadata.last_updated_at.
    const base = { type: 'pub.polis.post', url: POST, version: `sha256:${'a'.repeat(64)}`, author: ALICE, metadata: { title: 'One', published_at: old, last_updated_at: old } };
    const r = await register(w, { ...base, signature: await createServiceAttestation(JSON.stringify(base), w.alice.priv) });
    assertEquals(r.status, 400);
    // Taking the time out of a request, or putting one in, is not a way round: it is inside the signature.
    const { timestamp: _t, ...stripped } = await registration(w, 'pub.polis.comment', 'timed');
    assertEquals((await register(w, stripped)).status, 401);
    assertEquals((await register(w, { ...await registration(w, 'pub.polis.comment', 'untimed'), timestamp: at() })).status, 401);
  });
});

Deno.test('the same registration sent twice succeeds twice and acts once', async () => {
  await withWorld(async (w) => {
    await addSites(w);
    for (const type of Object.keys(KINDS)) {
      for (const form of ['untimed', 'timed'] as const) {
        const body = await registration(w, type, form, form === 'timed' ? 'c' : 'b');
        const first = await register(w, body);
        assertEquals(first.error, undefined, type);
        const before = { events: await eventCount(w), spent: await counted(w, 'content-register') };
        const second = await register(w, body);
        assertEquals(second.success, true, type);
        assertEquals(second.witness, first.witness, `${type}: a retry gets the countersignature it missed`);
        assertEquals(second.relationship_status, first.relationship_status, type);
        assertEquals({ events: await eventCount(w), spent: await counted(w, 'content-register') }, before, type);
      }
    }
  });
});

Deno.test('registering a comment again records a blessing request that was lost', async () => {
  await withWorld(async (w) => {
    await addSites(w);
    const body = await registration(w, 'pub.polis.comment', 'untimed');
    await register(w, body);
    await w.db.exec('DELETE FROM ds_relationship_metadata');
    assertEquals((await register(w, body)).relationship_status, 'pending');
    assertEquals((await w.db.query('SELECT status FROM ds_relationship_metadata')).length, 1);
  });
});

Deno.test("a replayed unpublish can't take down what was published again", async () => {
  await withWorld(async (w) => {
    await addSites(w);
    const type = 'pub.polis.post';
    await register(w, await registration(w, type, 'timed'));
    const down = await removal(w, type);
    assertEquals((await unpublishContent(w.db.storage, down) as Any).error, undefined);
    assertEquals((await register(w, await registration(w, type, 'timed', 'b'))).error, undefined);
    assertEquals((await unpublishContent(w.db.storage, down) as Any).status, 409);
    assertEquals((await row(w, type)).status, 'active');
  });
});

Deno.test('the write itself refuses an older request, whatever was checked before it', async () => {
  await withWorld(async (w) => {
    await addSites(w);
    const t0 = '2026-12-20T00:00:00.000Z';
    const t1 = '2026-12-20T00:00:00.001Z';
    const input = {
      type: 'pub.polis.post', url: POST, version: 'v', actor: ALICE, author: ALICE, signature: 's', signature_verified: true,
      key_id: 1, metadata: {},
    };
    assert(await w.db.storage.upsertContent({ ...input, signed_at: t1 }));
    assertEquals(await w.db.storage.upsertContent({ ...input, signed_at: t0 }), null);
    assertEquals(await w.db.storage.upsertContent({ ...input, signed_at: t1 }), null);
    assertEquals(await w.db.storage.unpublishContent(input.type, POST, t0), false);
    assertEquals(await w.db.storage.unpublishContent(input.type, POST, t1), true);
    assertEquals(await w.db.storage.upsertContent({ ...input, signed_at: null }), null);
    assertEquals((await row(w, input.type)).status, 'unpublished');
  });
});

// ── Sites ──────────────────────────────────────────────────────────────────

async function siteRequest(w: World, action: 'register' | 'unregister', timestamp?: string): Promise<Any> {
  return {
    version: 1, action, domain: ALICE, ...(timestamp && { timestamp }),
    signature: await createServiceAttestation(buildSiteCanonicalJSON(1, action, ALICE, timestamp), w.alice.priv),
  };
}
const join = (w: World, body: Any): Promise<Any> => registerSite(w.db.storage, body, w.ds.priv, 'https://ds.test');
const leave = async (w: World): Promise<Any> => await unregisterSite(w.db.storage, await siteRequest(w, 'unregister', at()));

for (const form of ['untimed', 'timed'] as const) {
  Deno.test(`site registration, ${form} - a stranger can't bring back a site that left`, async () => {
    await withWorld(async (w) => {
      const own = await siteRequest(w, 'register', form === 'timed' ? at() : undefined);
      assertEquals((await join(w, own)).error, undefined);
      assertEquals((await leave(w)).error, undefined);

      for (const signature of [own.signature, rewrapped(own.signature)]) {
        const r = await join(w, { ...own, signature, author_name: 'Alice is a fraud', email: 'mallory@example.net' });
        assertEquals(r.status, 409, JSON.stringify(r));
      }
      await w.db.exec(`UPDATE ds_events SET created_at = NOW() - INTERVAL '100 days'; SELECT archive_events(90);`);
      assertEquals((await join(w, own)).status, 409, 'once its event is in the archive');
      assertEquals(await w.db.storage.getSiteByDomain(ALICE), null);

      assertEquals((await join(w, await siteRequest(w, 'register', at()))).error, undefined, 'the owner may come back');
    });
  });
}

// ── Leaving ────────────────────────────────────────────────────────────────

const keys = (w: World) =>
  w.db.query<{ id: number; public_key: string; open: boolean }>(
    `SELECT id, public_key, valid_until IS NULL AS open FROM ds_key_history WHERE domain = '${ALICE}' ORDER BY id`,
  );

Deno.test('unregister - a site with content leaves, and what it published still verifies', async () => {
  await withWorld(async (w) => {
    assertEquals((await join(w, await siteRequest(w, 'register', at()))).error, undefined);
    const post = await registration(w, 'pub.polis.post', 'timed');
    assertEquals((await register(w, post)).error, undefined);

    const left = await leave(w);
    assertEquals([left.error, left.success], [undefined, true]);
    assertEquals(await w.db.storage.getSiteByDomain(ALICE), null);
    assertEquals((await w.db.storage.listSites({ sort: 'name', limit: 10 } as Any)).rows.length, 0, 'out of the directory');
    assertEquals((await register(w, await registration(w, 'pub.polis.post', 'timed', 'b'))).status, 403, 'it can no longer write');

    // Its post stays, and the key it is signed with is still served to whoever checks it.
    assertEquals((await row(w, 'pub.polis.post')).status, 'active');
    const [key] = await w.db.storage.getKeyHistory(ALICE);
    const { timestamp, signature, ...signed } = post;
    assert(await verifyEd25519Signature(JSON.stringify(contentRegisterCanonical(signed, null, timestamp)), signature, key.public_key));

    // It may come back under the same key: that is the same key, not a second one.
    assertEquals((await join(w, await siteRequest(w, 'register', at()))).error, undefined);
    assertEquals((await keys(w)).map((k) => k.open), [true]);
    assertEquals((await register(w, await registration(w, 'pub.polis.post', 'timed', 'c'))).error, undefined);
  });
});

Deno.test('unregister - a domain that comes back with a new key keeps the old one on record, closed', async () => {
  await withWorld(async (w) => {
    await join(w, await siteRequest(w, 'register', at()));
    await register(w, await registration(w, 'pub.polis.post', 'timed'));
    assertEquals((await leave(w)).error, undefined);

    const old = w.alice.pub;
    w.alice = generateKey();
    clearWellKnownCache();
    assertEquals((await join(w, await siteRequest(w, 'register', at()))).error, undefined);
    const kept = await keys(w);
    assertEquals(kept.map((k) => [k.public_key, k.open]), [[old, false], [w.alice.pub, true]]);
    assertEquals((await w.db.storage.getCurrentKey(ALICE))!.public_key, w.alice.pub);
    const [post] = await w.db.query<{ key_id: number }>('SELECT key_id FROM ds_content_metadata');
    assertEquals(post.key_id, kept[0].id, 'its earlier post is still tied to the key that signed it');
  });
});

Deno.test('unregister - a database made before the key history outlived a registration is brought up to date at boot', async () => {
  await withWorld(async (w) => {
    await w.db.exec(`ALTER TABLE ds_key_history DROP CONSTRAINT IF EXISTS ds_key_history_domain_fkey;
      ALTER TABLE ds_key_history ADD CONSTRAINT ds_key_history_domain_fkey
        FOREIGN KEY (domain) REFERENCES ds_registered_sites(domain) ON DELETE CASCADE`);
    await w.db.migrate();
    await join(w, await siteRequest(w, 'register', at()));
    await register(w, await registration(w, 'pub.polis.post', 'timed'));
    assertEquals((await leave(w)).error, undefined);
    assertEquals((await keys(w)).length, 1);
  });
});

Deno.test('site registration - what the request does not sign is never stored', async () => {
  await withWorld(async (w) => {
    const own = await siteRequest(w, 'register', at());
    const r = await join(w, { ...own, author_name: 'Mallory', email: 'mallory@example.net', description: 'words', extra: 'x'.repeat(100) });
    assertEquals(r.error, undefined);
    const site = (await w.db.storage.getSiteByDomain(ALICE))!;
    assertEquals([site.author_name, site.email, site.description], ['Alice', 'alice@example.org', null]);
    assertEquals(Object.keys(site.registration_payload).sort(), ['action', 'domain', 'signature', 'timestamp', 'version']);
  });
});

Deno.test("site registration - a name that can't be stored is no name, and never stops the site's requests", async () => {
  for (const [name, stored] of [['A\0', null], ['A\ud83d', null], ['a'.repeat(199) + '😀', 'a'.repeat(199)], ['Zoë 😀', 'Zoë 😀']] as const) {
    await withWorld(async (w) => {
      setOutboundStub(() => Promise.resolve(new Response(JSON.stringify({ public_key: w.alice.pub, author_name: name }))));
      clearWellKnownCache();
      assertEquals((await join(w, await siteRequest(w, 'register', at()))).error, undefined);
      assertEquals((await w.db.storage.getSiteByDomain(ALICE))!.author_name, stored);
      assertEquals((await register(w, await registration(w, 'pub.polis.post', 'timed'))).error, undefined);
    });
  }
});

Deno.test('site registration - the countersignature covers the same bytes for either form', async () => {
  // Every verifier already shipped rebuilds {version, action, domain}.
  for (const timed of [false, true]) {
    await withWorld(async (w) => {
      const r = await join(w, await siteRequest(w, 'register', timed ? at() : undefined));
      assert(await verifyEd25519Signature(`{"version":1,"action":"register","domain":"${ALICE}"}`, r.service_attestation, w.ds.pub));
    });
  }
});

Deno.test('a site request naming anything but a plain domain is refused before it is fetched', async () => {
  await withWorld(async (w) => {
    const asked: string[] = [];
    setOutboundStub((url) => {
      asked.push(url);
      return Promise.resolve(Response.json({ public_key: w.alice.pub }));
    });
    for (const domain of [
      'alice.polis.pub@attacker.com', 'x@10.0.0.1', 'x@169.254.169.254', 'victim.com/any/path?', 'victim.com:8443', 'victim.com#',
      'victim', '10.0.0.1', '[::1]', ' alice.polis.pub', '-a.com', `${'a'.repeat(64)}.com`, '', null, 7, undefined,
    ]) {
      const body = { ...(await siteRequest(w, 'register', at())), domain };
      assertEquals((await join(w, body)).status, 400, String(domain));
      assertEquals((await unregisterSite(w.db.storage, { ...body, action: 'unregister' }) as Any).status, 400, String(domain));
      assertEquals((await rotateKey(w.db.storage, body) as Any).status, 400, String(domain));
      assertEquals((await announceBranch(w.db.storage, body) as Any).status, 400, String(domain));
      if (typeof domain === 'string' && domain !== '') {
        const r = await authenticateGetRequest({ domain, signature: 'x', timestamp: at() });
        assertEquals('code' in r && r.code, 'AUTH_INVALID_DOMAIN', domain);
      }
    }
    assertEquals(asked, [], 'the DS asked an address it was given');
  });
});

Deno.test('a site request signed for one action is refused by the other endpoint', async () => {
  await withWorld(async (w) => {
    const registerRequest = await siteRequest(w, 'register', at());
    assertEquals((await join(w, await siteRequest(w, 'unregister', at()))).status, 400);
    assertEquals((await join(w, registerRequest)).error, undefined);
    assertEquals((await unregisterSite(w.db.storage, registerRequest) as Any).status, 400);
    assert(await w.db.storage.getSiteByDomain(ALICE), 'a registration unregistered the site');
  });
});

// ── The stream ─────────────────────────────────────────────────────────────

Deno.test("the stream serves no registration's signature, and still serves the others", async () => {
  await withWorld(async (w) => {
    await addSites(w);
    for (const type of Object.keys(KINDS)) assertEquals((await register(w, await registration(w, type, 'untimed'))).error, undefined);
    await remove(w, 'pub.polis.tag');
    await remove(w, 'pub.polis.post');
    const payload = { target_domain: BOB, timestamp: at() };
    await publishToStream(w.db.storage, {
      type: 'pub.polis.follow.announced', actor: ALICE, payload,
      signature: await createServiceAttestation(buildStreamCanonicalJSON('pub.polis.follow.announced', payload), w.alice.priv),
    });

    const all = { since: '0', limit: 100 };
    const answers = {
      stream: (await queryStream(w.db.storage, all, anonymous)).events,
      batch: (await queryStreamBatch(w.db.storage, [all], anonymous)).results[0].events,
      unified: (await queryStreamUnified(w.db.storage, { ...all, actors: [ALICE], involvedDomain: ALICE } as Any, anonymous)).events,
    };
    for (const [name, events] of Object.entries(answers)) {
      assert(events.length >= 8, `${name}: ${events.length} events`);
      for (const e of events) {
        assertEquals('signature' in e, !REGISTRATION_SIGNED_EVENTS.has(e.type), `${name}: ${e.type}`);
      }
    }
  });
});

Deno.test('every event type the service can store says whose signature it carries', async () => {
  const known = new Set([...REGISTRATION_SIGNED_EVENTS, ...REQUEST_SIGNED_EVENTS]);
  assertEquals(known.size, REGISTRATION_SIGNED_EVENTS.size + REQUEST_SIGNED_EVENTS.size, 'a type is in both lists');
  const named = new Set<string>();
  for (const file of ['content', 'sites', 'keys', 'branch', 'relationships', 'stream']) {
    const src = await Deno.readTextFile(new URL(`../../core/handlers/${file}.ts`, import.meta.url));
    // Past participles of the core types are event names; everything else quoted is a type or a predicate.
    for (const m of src.matchAll(/'(pub\.polis\.[a-z_.]+\.(?:published|republished|unpublished|requested|granted|denied|applied|removed|issued|withdrawn|registered|reregistered|key_rotated|branched|announced))'/g)) named.add(m[1]);
  }
  const validation = await Deno.readTextFile(new URL('../../core/validation.ts', import.meta.url));
  const allowed = validation.split('const POLIS_CLIENT_ALLOWED_TYPES = [')[1].split('];')[0];
  for (const m of allowed.matchAll(/'([^']+)'/g)) named.add(m[1]);
  assert(named.size > 15, `found only ${named.size} event names: has the way they are written changed?`);
  assertEquals([...named].filter((t) => !known.has(t)), [], 'add each to REGISTRATION_SIGNED_EVENTS or REQUEST_SIGNED_EVENTS in core/stream.ts');
});

Deno.test('sameSignature compares the signature, not its wrapping', async () => {
  const key = generateKey();
  const a = await createServiceAttestation('a', key.priv);
  assert(sameSignature(a, rewrapped(a)));
  assertEquals(sameSignature(a, await createServiceAttestation('b', key.priv)), false);
  assertEquals(sameSignature(a, 'not a signature'), false);
});

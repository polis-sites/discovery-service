/**
 * A site's per-domain rate limit is spent only by requests its own key signed.
 *
 * The limits used to be counted before the signature was checked, so anyone could spend them with requests
 * nobody signed: six an hour from one address kept a site from rotating a compromised key, unregistering or
 * unpublishing. For every signed write this sends more than the limit's worth of requests the site did not
 * sign, then the site's own, which must succeed; then it fills the limit and checks that it still holds.
 *
 * What bounds unsigned requests instead is the per-client limit, which every write route counts before it
 * reads the body (the last test here).
 *
 * The same requests also show what an operator's block covers: every write that adds something, and none of
 * the three by which a site leaves.
 *
 *   deno test --allow-read --allow-net --allow-env --allow-write server/src/domain-limit-after-signature_test.ts
 */

import { setOutboundStub } from '../../core/outbound.ts';
import { assert, assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { ed25519 } from 'https://esm.sh/@noble/curves@1.4.0/ed25519';

import { DEFAULT_CONFIG } from '../../core/config.ts';
import { announceBranch, buildSiteBranchedCanonicalJSON } from '../../core/handlers/branch.ts';
import { registerContent, unpublishContent, unregisterContent } from '../../core/handlers/content.ts';
import { buildKeyRotationCanonicalJSON, rotateKey } from '../../core/handlers/keys.ts';
import { updateRelationship } from '../../core/handlers/relationships.ts';
import { registerSite, unregisterSite } from '../../core/handlers/sites.ts';
import { publishToStream } from '../../core/handlers/stream.ts';
import { getDSDefaultPolicies } from '../../core/policy.ts';
import { invalidateDSPolicies, setDSPolicies } from '../../core/stream.ts';
import {
  buildContentUnregisterCanonicalJSON,
  buildRelationshipCanonicalJSON,
  buildSiteCanonicalJSON,
  buildStreamCanonicalJSON,
  clearWellKnownCache,
  createServiceAttestation,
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
const SOURCE = 'source.example.org';
const POST = `https://${ALICE}/posts/one.md`;
const TAG = `https://${ALICE}/tags/reading/one`;
const COMMENT = `https://${BOB}/comments/one.md`;
const LIMITS = DEFAULT_CONFIG.domainRateLimits;

type Result = { success?: true; error?: string; status?: number | string };
// deno-lint-ignore no-explicit-any
type Body = any;

interface World {
  db: TestDatabase;
  alice: ReturnType<typeof generateKey>;
  source: ReturnType<typeof generateKey>;
  ds: ReturnType<typeof generateKey>;
}

/** Run with a fresh database whose sites answer for their own keys. */
async function withWorld(fn: (w: World) => Promise<void>): Promise<void> {
  const db = await openTestDatabase();
  const w: World = { db, alice: generateKey(), source: generateKey(), ds: generateKey() };
  clearWellKnownCache();
  setWakeEnabled(false);
  setDSPolicies(getDSDefaultPolicies());
  setOutboundStub((input: string) => {
    const url = new URL(input);
    const key = url.hostname === SOURCE ? w.source : w.alice;
    return Promise.resolve(new Response(JSON.stringify({ public_key: key.pub }), { status: 200 }));
  });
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

async function addSite(w: World, domain: string, pub: string): Promise<void> {
  await w.db.exec(`
    INSERT INTO ds_registered_sites (domain, registry_url, registration_version, registration_payload, owner_signature, service_attestation)
    VALUES ('${domain}', 'https://ds.test/${domain}', 1, '{}', 'sig', 'att');
    INSERT INTO ds_key_history (domain, public_key, valid_from) VALUES ('${domain}', '${pub}', NOW() - INTERVAL '1 minute');
  `);
}

const now = () => new Date().toISOString();

interface Endpoint {
  name: string;
  /** The counter's name in admin_rate_limits. */
  counter: string;
  limit: number;
  setup?: (w: World) => Promise<void>;
  /** The request, complete and fresh, signed with `priv`. */
  request: (w: World, priv: string) => Promise<Body>;
  send: (w: World, body: Body) => Promise<Result>;
}

const ENDPOINTS: Endpoint[] = [
  {
    name: 'key rotation',
    counter: 'key-rotate',
    limit: LIMITS.sitesRegister,
    setup: (w) => addSite(w, ALICE, w.alice.pub),
    request: async (w, priv) => {
      const next = generateKey().pub;
      const timestamp = now();
      return {
        domain: ALICE,
        old_key: w.alice.pub,
        new_key: next,
        timestamp,
        transition_sig: await createServiceAttestation(
          buildKeyRotationCanonicalJSON(ALICE, w.alice.pub, next, timestamp),
          priv,
        ),
      };
    },
    send: (w, body) => rotateKey(w.db.storage, body),
  },
  {
    name: 'site registration',
    counter: 'sites-register',
    limit: LIMITS.sitesRegister,
    request: async (_w, priv) => ({
      version: 1,
      action: 'register',
      domain: ALICE,
      signature: await createServiceAttestation(buildSiteCanonicalJSON(1, 'register', ALICE), priv),
    }),
    send: (w, body) => registerSite(w.db.storage, body, w.ds.priv, 'https://ds.test'),
  },
  {
    name: 'site unregistration',
    counter: 'sites-unregister',
    limit: LIMITS.sitesUnregister,
    setup: (w) => addSite(w, ALICE, w.alice.pub),
    request: async (_w, priv) => {
      const timestamp = now();
      return {
        version: 1,
        action: 'unregister',
        domain: ALICE,
        timestamp,
        signature: await createServiceAttestation(buildSiteCanonicalJSON(1, 'unregister', ALICE, timestamp), priv),
      };
    },
    send: (w, body) => unregisterSite(w.db.storage, body),
  },
  {
    name: 'content unregistration',
    counter: 'content-unregister',
    limit: LIMITS.contentUnregister,
    setup: async (w) => {
      await addSite(w, ALICE, w.alice.pub);
      await addContent(w, 'pub.polis.tag', TAG);
    },
    request: (_w, priv) => contentRemoval('pub.polis.tag', TAG, priv),
    send: (w, body) => unregisterContent(w.db.storage, body),
  },
  {
    name: 'content unpublish',
    counter: 'content-unpublish',
    limit: LIMITS.contentUnpublish,
    setup: async (w) => {
      await addSite(w, ALICE, w.alice.pub);
      await addContent(w, 'pub.polis.post', POST);
    },
    request: (_w, priv) => contentRemoval('pub.polis.post', POST, priv),
    send: (w, body) => unpublishContent(w.db.storage, body),
  },
  {
    name: 'branch announcement',
    counter: 'site-branched',
    limit: LIMITS.sitesRegister,
    setup: async (w) => {
      await addSite(w, SOURCE, w.source.pub);
      await addSite(w, ALICE, w.alice.pub);
      // The source's key was witnessed before the handover, the branch after it.
      await w.db.exec(`UPDATE ds_key_history SET valid_from = NOW() - INTERVAL '1 day' WHERE domain = '${SOURCE}'`);
    },
    request: async (w, priv) => {
      const handedOver = new Date(Date.now() - 60 * 60 * 1000).toISOString();
      const transition_sig = await createServiceAttestation(
        buildKeyRotationCanonicalJSON(SOURCE, w.source.pub, w.alice.pub, handedOver),
        w.source.priv,
      );
      const timestamp = now();
      return {
        domain: ALICE,
        source_domain: SOURCE,
        handover: { old_key: w.source.pub, new_key: w.alice.pub, timestamp: handedOver, transition_sig },
        timestamp,
        signature: await createServiceAttestation(
          buildSiteBranchedCanonicalJSON(ALICE, SOURCE, transition_sig, timestamp),
          priv,
        ),
      };
    },
    send: (w, body) => announceBranch(w.db.storage, body),
  },
  {
    name: 'blessing decision',
    counter: 'relationship-update',
    limit: LIMITS.relationshipUpdate,
    setup: async (w) => {
      await addSite(w, ALICE, w.alice.pub);
      await w.db.exec(`
        INSERT INTO ds_relationship_metadata (type, source_url, target_url, actor, status, signature)
        VALUES ('pub.polis.comment.blessing', '${COMMENT}', '${POST}', '${BOB}', 'pending', 'sig');
      `);
    },
    request: async (_w, priv) => {
      const r = { type: 'pub.polis.comment.blessing', source_url: COMMENT, target_url: POST, action: 'grant', timestamp: now() };
      return {
        ...r,
        signature: await createServiceAttestation(
          buildRelationshipCanonicalJSON(r.type, r.source_url, r.target_url, r.action, r.timestamp),
          priv,
        ),
      };
    },
    send: (w, body) => updateRelationship(w.db.storage, body),
  },
  // These two counted after the signature already; they are here so they stay that way.
  {
    name: 'content registration',
    counter: 'content-register',
    limit: LIMITS.contentRegister,
    setup: (w) => addSite(w, ALICE, w.alice.pub),
    request: async (_w, priv) => {
      const r = {
        type: 'pub.polis.post',
        url: POST,
        version: 'sha256:' + 'a'.repeat(64),
        author: ALICE,
        metadata: { title: 'One', published_at: '2026-12-01T00:00:00Z', last_updated_at: now() },
      };
      return { ...r, signature: await createServiceAttestation(JSON.stringify(r), priv) };
    },
    send: (w, body) => registerContent(w.db.storage, body),
  },
  {
    name: 'stream publish',
    counter: 'stream-publish',
    limit: LIMITS.streamPublish,
    setup: (w) => addSite(w, ALICE, w.alice.pub),
    request: async (_w, priv) => {
      const type = 'pub.polis.follow.announced';
      const payload = { target_domain: BOB, timestamp: now() };
      return {
        type,
        actor: ALICE,
        payload,
        signature: await createServiceAttestation(buildStreamCanonicalJSON(type, payload), priv),
      };
    },
    send: (w, body) => publishToStream(w.db.storage, body),
  },
];

async function addContent(w: World, type: string, url: string): Promise<void> {
  await w.db.exec(`
    INSERT INTO ds_content_metadata (type, url, version, author, actor, metadata, signature, key_id)
    SELECT '${type}', '${url}', 'v1', '${ALICE}', '${ALICE}', '{}', 'sig', id FROM ds_key_history WHERE domain = '${ALICE}';
  `);
}

async function contentRemoval(type: string, url: string, priv: string): Promise<Body> {
  const timestamp = now();
  return {
    type,
    url,
    timestamp,
    signature: await createServiceAttestation(buildContentUnregisterCanonicalJSON(type, url, timestamp), priv),
  };
}

/** How much of ALICE's limit is spent, summed over windows so an hour turning mid-test cannot hide any. */
async function spent(w: World, counter: string): Promise<number> {
  const rows = await w.db.query<{ n: number }>(
    `SELECT COALESCE(SUM(request_count), 0)::int AS n FROM admin_rate_limits WHERE domain = '${ALICE}' AND endpoint = '${counter}'`,
  );
  return rows[0].n;
}

/** Spend the whole limit, in this window and the next, so an hour turning mid-test cannot empty it. */
async function fill(w: World, counter: string, limit: number): Promise<void> {
  await w.db.exec(`
    INSERT INTO admin_rate_limits (domain, endpoint, window_start, request_count)
    SELECT '${ALICE}', '${counter}', rate_limit_window_start(NOW(), 3600) + h * INTERVAL '1 hour', ${limit}
    FROM generate_series(0, 1) AS h;
  `);
}

/** Empty the database, so a second scenario can start over without the seconds a new one takes. */
async function startOver(w: World): Promise<void> {
  await w.db.exec(`
    TRUNCATE ds_registered_sites, ds_key_history, ds_content_metadata, ds_relationship_metadata, ds_events,
      admin_rate_limits RESTART IDENTITY CASCADE
  `);
}

for (const e of ENDPOINTS) {
  Deno.test(`${e.name} - only requests the site signed spend its limit`, async (t) => {
    await withWorld(async (w) => {
      await t.step('requests it did not sign spend nothing, and its own then succeeds', async () => {
        await e.setup?.(w);
        const mallory = generateKey();
        // Complete and fresh, so each one gets as far as the signature check, and is refused there.
        const forged = await e.request(w, mallory.priv);
        for (let i = 0; i <= e.limit; i++) {
          const r = await e.send(w, forged);
          assertEquals(r.status, 401, `forged request ${i + 1}: ${r.status} ${r.error}`);
        }
        // And the cheapest thing a stranger can send: the names, and nothing signed.
        const { domain, url, type, target_url, actor } = forged;
        for (let i = 0; i <= e.limit; i++) {
          const r = await e.send(w, { domain, url, type, target_url, actor });
          assert(r.error && r.status !== 429, `bare request ${i + 1}: ${r.status} ${r.error}`);
        }
        assertEquals(await spent(w, e.counter), 0, 'an unsigned request spent the limit');

        const own = await e.send(w, await e.request(w, w.alice.priv));
        assertEquals(own.error, undefined, `the site's own request: ${own.status} ${own.error}`);
        assertEquals(await spent(w, e.counter), 1, "the site's own request is counted");
      });

      await startOver(w);
      await t.step('the limit still holds for requests it did sign', async () => {
        await e.setup?.(w);
        await fill(w, e.counter, e.limit);
        const r = await e.send(w, await e.request(w, w.alice.priv));
        assertEquals(r.status, 429, `${r.status} ${r.error}`);
        assert(r.error?.includes('Rate limit exceeded'), r.error);
      });
    });
  });
}

// A block covers every write that adds something, and none that takes something away.
const LEAVING = new Set(['site unregistration', 'content unregistration', 'content unpublish']);

for (const e of ENDPOINTS) {
  const leaving = LEAVING.has(e.name);
  Deno.test(`${e.name} - a blocked domain is ${leaving ? 'still served' : 'refused before its key is fetched'}`, async () => {
    await withWorld(async (w) => {
      await e.setup?.(w);
      const send = async (rules: string[]) => {
        setDSPolicies([...rules.map((policy) => ({ active: true, policy })), ...getDSDefaultPolicies()]);
        return await e.send(w, await e.request(w, w.alice.priv));
      };
      if (leaving) {
        assertEquals((await send([`deny all from all at ${ALICE}`])).error, undefined);
        return;
      }
      setOutboundStub(() => {
        throw new Error('a refused write fetched something');
      });
      for (const at of [ALICE, '*.example.org', `*.${ALICE}`]) {
        const r = await send([`deny all from all at ${at}`]);
        assertEquals([r.status, r.error], [403, `Denied by operator policy: deny all from all at ${at}`]);
      }
      assertEquals(await spent(w, e.counter), 0);
      // Rules that can't be read are no verdict on the domain.
      invalidateDSPolicies();
      const storage = w.db.storage;
      const read = storage.getOperatorPolicies;
      storage.getOperatorPolicies = () => Promise.reject(new Error('down'));
      assertEquals((await e.send(w, await e.request(w, w.alice.priv))).status, 503);
      storage.getOperatorPolicies = read;
    });
  });
}

Deno.test('site registration - repeating a registration that changes nothing spends none of the limit', async () => {
  // A registration's signature is public (it is on the stream event) and carries no time, so a stranger can
  // send it again and it verifies. Counted, five of those an hour would hold the site's limit spent.
  await withWorld(async (w) => {
    const e = ENDPOINTS.find((x) => x.counter === 'sites-register')!;
    const own = await e.request(w, w.alice.priv);
    assertEquals((await e.send(w, own)).error, undefined);
    for (let i = 0; i <= e.limit; i++) assertEquals((await e.send(w, own)).error, undefined);
    assertEquals(await spent(w, e.counter), 1);
  });
});

Deno.test('every write route counts the client before it reads the body', async () => {
  const src = await Deno.readTextFile(new URL('./index.ts', import.meta.url));
  const routes = src.split(/^(?=app\.)/m).filter((r) => r.startsWith('app.post('));
  assert(routes.length >= 9, `found only ${routes.length} POST routes: has their form changed?`);
  for (const route of routes) {
    const name = route.slice(0, route.indexOf(','));
    const limit = route.indexOf('await checkIPLimit(c.req.raw,');
    const refuse = route.indexOf('if (rateLimited) return rateLimited;');
    const body = route.indexOf('safeParseBody(c)');
    assert(limit > 0 && limit < refuse && refuse < body, `${name}: the per-client limit is not checked before the body`);
  }
});

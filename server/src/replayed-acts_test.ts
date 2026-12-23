/**
 * A signed request is accepted once, and acts on one thing take effect in the
 * order they were signed. The signature on every act here is on the public
 * stream, so anyone can send it again within its five minutes; and an honest
 * request can be held up until after a later one.
 *
 *   deno test --allow-read --allow-net --allow-env --allow-write server/src/replayed-acts_test.ts
 */

import { assert, assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { ed25519 } from 'https://esm.sh/@noble/curves@1.4.0/ed25519';

import { registerContent, unpublishContent, unregisterContent } from '../../core/handlers/content.ts';
import { updateRelationship } from '../../core/handlers/relationships.ts';
import { publishToStream } from '../../core/handlers/stream.ts';
import { setOutboundStub } from '../../core/outbound.ts';
import { getDSDefaultPolicies } from '../../core/policy.ts';
import { invalidateDSPolicies, setDSPolicies } from '../../core/stream.ts';
import {
  buildContentUnregisterCanonicalJSON,
  buildRelationshipCanonicalJSON,
  buildStreamCanonicalJSON,
  clearWellKnownCache,
  contentRegisterCanonical,
  createServiceAttestation,
} from '../../core/validation.ts';
import { setWakeEnabled } from '../../core/wake.ts';
import { openTestDatabase, type TestDatabase } from './testing/pglite.ts';

const ALICE = 'alice.polis.pub';
const BOB = 'bob.polis.pub';
// deno-lint-ignore no-explicit-any
type Any = any;

interface World {
  db: TestDatabase;
  priv: string;
}

async function withWorld(fn: (w: World) => Promise<void>): Promise<void> {
  const raw = ed25519.utils.randomPrivateKey();
  const pub = `ssh-ed25519 ${btoa(String.fromCharCode(
    0, 0, 0, 11, ...new TextEncoder().encode('ssh-ed25519'), 0, 0, 0, 32, ...ed25519.getPublicKey(raw),
  ))}`;
  const w: World = { db: await openTestDatabase(), priv: btoa(String.fromCharCode(...raw)) };
  clearWellKnownCache();
  setWakeEnabled(false);
  setDSPolicies(getDSDefaultPolicies());
  setOutboundStub(() => Promise.resolve(Response.json({ public_key: pub })));
  try {
    for (const d of [ALICE, BOB]) {
      await w.db.exec(`
        INSERT INTO ds_registered_sites (domain, registry_url, registration_version, registration_payload, owner_signature, service_attestation)
        VALUES ('${d}', 'https://ds.test/${d}', 1, '{}', 'sig', 'att');
        INSERT INTO ds_key_history (domain, public_key, valid_from) VALUES ('${d}', '${pub}', NOW() - INTERVAL '1 minute');
      `);
    }
    await fn(w);
  } finally {
    setOutboundStub(null);
    setWakeEnabled(true);
    invalidateDSPolicies();
    clearWellKnownCache();
    await w.db.close();
  }
}

let tick = 0;
const at = () => new Date(Date.now() - 60_000 + ++tick * 10).toISOString();
const spent = async (w: World, endpoint: string) =>
  Number((await w.db.query<{ n: string }>(`SELECT COALESCE(SUM(request_count), 0) AS n FROM admin_rate_limits WHERE endpoint = '${endpoint}'`))[0].n);

// ── The stream ───────────────────────────────────────────────────────

async function event(w: World, type: string, payload: Record<string, unknown>): Promise<Any> {
  return { type, actor: ALICE, payload, signature: await createServiceAttestation(buildStreamCanonicalJSON(type, payload), w.priv) };
}
const follow = (w: World, timestamp?: string, target = BOB) => event(w, 'pub.polis.follow.announced', { target_domain: target, ...(timestamp && { timestamp }) });
const unfollow = (w: World, timestamp?: string) => event(w, 'pub.polis.follow.removed', { target_domain: BOB, ...(timestamp && { timestamp }) });
const publish = (w: World, e: Any): Promise<Any> => publishToStream(w.db.storage, structuredClone(e));

Deno.test('stream - an event already published is refused and not counted, recent or archived, timed or not', async () => {
  await withWorld(async (w) => {
    for (const e of [await follow(w, at()), await follow(w, undefined, 'carol.polis.pub')]) {
      assertEquals((await publish(w, e)).error, undefined);
      const before = await spent(w, 'stream-publish');
      for (let i = 0; i < 3; i++) assertEquals((await publish(w, e)).status, 409);
      // The same signature, its armour wrapped differently.
      const body = e.signature.replace(/-----[A-Z ]+-----|\s/g, '');
      const rewrapped = `-----BEGIN SSH SIGNATURE-----\n${body}\n-----END SSH SIGNATURE-----`;
      assertEquals((await publish(w, { ...e, signature: rewrapped })).status, 409);
      assertEquals(await spent(w, 'stream-publish'), before);

      await w.db.exec(`UPDATE ds_events SET created_at = NOW() - INTERVAL '100 days'; SELECT archive_events(90);`);
      assertEquals((await publish(w, e)).status, 409, 'archived');
    }
  });
});

Deno.test("stream - a replayed follow can't outlive the unfollow", async () => {
  await withWorld(async (w) => {
    const followed = () => w.db.storage.followedTargets(ALICE);
    const first = await follow(w, at());
    await publish(w, first);
    await publish(w, await follow(w, at()));
    assertEquals(await followed(), [BOB]);
    await publish(w, await unfollow(w, at()));
    assertEquals(await followed(), [], 'two announcements and one removal: the removal is the latest');
    assertEquals((await publish(w, first)).status, 409);
    assertEquals(await followed(), []);
    await publish(w, await follow(w, at()));
    assertEquals(await followed(), [BOB]);
  });
});

Deno.test('followedTargets - copies already on the stream no longer hold a follow up, in either table', async () => {
  await withWorld(async (w) => {
    const row = (type: string, target: string) =>
      `INSERT INTO ds_events (type, actor, signature, payload, signed_by, principal, authority)
       VALUES ('${type}', '${ALICE}', 's', '{"target_domain":"${target}"}', '${ALICE}', '${ALICE}', 'self');`;
    await w.db.exec(row('pub.polis.follow.announced', 'Bob.polis.pub').repeat(3));
    await w.db.exec(row('pub.polis.follow.announced', 'carol.polis.pub'));
    await w.db.exec(`UPDATE ds_events SET created_at = NOW() - INTERVAL '100 days'; SELECT archive_events(90);`);
    assertEquals((await w.db.storage.followedTargets(ALICE)).sort(), [BOB, 'carol.polis.pub']);
    await w.db.exec(row('pub.polis.follow.removed', BOB));
    assertEquals(await w.db.storage.followedTargets(ALICE), ['carol.polis.pub']);
  });
});

Deno.test('stream - a follow signed before an unfollow and arriving after it changes nothing', async () => {
  await withWorld(async (w) => {
    const late = await follow(w, at());
    assertEquals((await publish(w, await unfollow(w, at()))).error, undefined);
    assertEquals((await publish(w, late)).status, 409);
    assertEquals(await w.db.storage.followedTargets(ALICE), []);
    assertEquals((await publish(w, await follow(w, at(), 'carol.polis.pub'))).error, undefined, 'another target is unaffected');
  });
});

Deno.test('stream - an actor that is not a plain domain is refused', async () => {
  await withWorld(async (w) => {
    const e = await follow(w, at());
    for (const actor of ['alice.polis.pub@evil.com', 'x@10.0.0.1', 'x@169.254.169.254', 'victim.com/any/path?', 'a b.com', '']) {
      assertEquals((await publish(w, { ...e, actor })).status, 400, actor);
    }
  });
});

// ── Blessing decisions ───────────────────────────────────────────────

const COMMENT = `https://${BOB}/comments/one.md`;
const POST = `https://${ALICE}/posts/one.md`;

async function decision(w: World, action: 'grant' | 'deny', timestamp = at()): Promise<Any> {
  const type = 'pub.polis.comment.blessing';
  return {
    type, source_url: COMMENT, target_url: POST, action, timestamp,
    signature: await createServiceAttestation(buildRelationshipCanonicalJSON(type, COMMENT, POST, action, timestamp), w.priv),
  };
}
const decide = (w: World, d: Any): Promise<Any> => updateRelationship(w.db.storage, d);
async function withComment(fn: (w: World) => Promise<void>): Promise<void> {
  await withWorld(async (w) => {
    await w.db.storage.upsertRelationship({
      type: 'pub.polis.comment.blessing', source_url: COMMENT, target_url: POST, actor: BOB, status: 'pending', signature: null, metadata: {},
    });
    await fn(w);
  });
}
const status = async (w: World) => (await w.db.storage.getRelationship('pub.polis.comment.blessing', COMMENT, POST))!.status;
const events = async (w: World) => (await w.db.query('SELECT 1 FROM ds_events')).length;

Deno.test("blessing - a replayed grant can't undo a later deny, nor a late one, and neither is counted", async () => {
  await withComment(async (w) => {
    const grant = await decision(w, 'grant');
    const late = await decision(w, 'grant');
    assertEquals((await decide(w, grant)).status, 'granted');
    assertEquals((await decide(w, await decision(w, 'deny'))).status, 'denied');
    const [counted, seen] = [await spent(w, 'relationship-update'), await events(w)];
    for (const d of [grant, late]) assertEquals((await decide(w, d)).status, 409);
    assertEquals(await status(w), 'denied');
    assertEquals([await spent(w, 'relationship-update'), await events(w)], [counted, seen]);
    assertEquals((await decide(w, await decision(w, 'grant'))).status, 'granted', 'the author may change their mind');
  });
});

Deno.test('blessing - the same decision sent twice succeeds twice and acts once', async () => {
  await withComment(async (w) => {
    const grant = await decision(w, 'grant');
    await decide(w, grant);
    const [counted, seen] = [await spent(w, 'relationship-update'), await events(w)];
    const again = await decide(w, grant);
    assertEquals([again.success, again.status], [true, 'granted']);
    assertEquals([await spent(w, 'relationship-update'), await events(w)], [counted, seen]);
  });
});

Deno.test('blessing - the write itself refuses an older decision, whatever was checked before it', async () => {
  await withComment(async (w) => {
    const [older, newer] = [at(), at()];
    const set = (to: string, when: string) =>
      w.db.storage.updateRelationshipStatus('pub.polis.comment.blessing', COMMENT, POST, to, 's', when);
    assert(await set('denied', newer));
    assertEquals(await set('granted', older), null);
    assertEquals(await status(w), 'denied');
  });
});

// ── Tags ─────────────────────────────────────────────────────────────

Deno.test('tag removal - sent again, it changes nothing and is not counted', async () => {
  await withWorld(async (w) => {
    const type = 'pub.polis.tag';
    const url = `https://${ALICE}/tags/reading/one.md`;
    const base = { type, url, version: `sha256:${'a'.repeat(64)}`, author: ALICE, metadata: { tag: 'reading', target: POST } };
    const register = async (timestamp: string): Promise<Any> => {
      const signature = await createServiceAttestation(JSON.stringify(contentRegisterCanonical(base, null, timestamp)), w.priv);
      return await registerContent(w.db.storage, { ...base, timestamp, signature });
    };
    assertEquals((await register(at())).error, undefined);
    const timestamp = at();
    const removal = { type, url, timestamp, signature: await createServiceAttestation(buildContentUnregisterCanonicalJSON(type, url, timestamp), w.priv) };
    assertEquals((await unregisterContent(w.db.storage, removal) as Any).success, true);
    const [counted, seen] = [await spent(w, 'content-unregister'), await events(w)];
    assertEquals((await unregisterContent(w.db.storage, removal) as Any).success, true);
    assertEquals([await spent(w, 'content-unregister'), await events(w)], [counted, seen]);

    assertEquals((await register(at())).error, undefined, 'tagged again');
    assertEquals((await unregisterContent(w.db.storage, removal) as Any).status, 409);
    assertEquals((await w.db.storage.getContentByTypeAndUrl(type, url))!.status, 'active');
  });
});

// ── One removal presented as the other ───────────────────────────────

Deno.test('removal - an unregister and an unpublish sign the same bytes, and no type is accepted by both', async () => {
  await withWorld(async (w) => {
    for (const type of ['pub.polis.post', 'pub.polis.comment', 'pub.polis.tag', 'pub.polis.attestation']) {
      const url = `https://${ALICE}/${type}/one.md`;
      const timestamp = at();
      const signature = await createServiceAttestation(buildContentUnregisterCanonicalJSON(type, url, timestamp), w.priv);
      const removal = { type, url, timestamp, signature };
      // Neither exists here, so an endpoint that takes the type answers something other than 400.
      const takes = [
        (await unregisterContent(w.db.storage, removal) as Any).status !== 400,
        (await unpublishContent(w.db.storage, removal) as Any).status !== 400,
      ];
      const expected = type === 'pub.polis.tag' ? [true, false] : type === 'pub.polis.attestation' ? [false, false] : [false, true];
      assertEquals(takes, expected, type);
    }
  });
});

/**
 * Deleting an account on the discovery service: everything the site DID goes,
 * in one transaction, and what others did stays (docs/ds/what-it-knows.md).
 *
 *   deno test --allow-read --allow-net --allow-env --allow-write server/src/account_deletion_test.ts
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import type { Context } from 'jsr:@hono/hono@4.13.8';

import { adminRoutes } from './admin-routes.ts';
import { createAdminAuditLogger } from './admin-audit.ts';
import { WritePause } from './write-pause.ts';
import { openTestDatabase, type TestDatabase } from './testing/pglite.ts';

const BLESSING = 'pub.polis.comment.blessing';
const GONE = 'gone.polis.pub';
const BOB = 'bob.polis.pub';
const CAROL = 'carol.polis.pub';

async function register(db: TestDatabase, domain: string, n: number): Promise<number> {
  await db.exec(`INSERT INTO ds_registered_sites (domain, registry_url, author_name, registration_payload, owner_signature, service_attestation)
    VALUES ('${domain}', 'https://${domain}', 'Name', '{}', 'sig', 'att')`);
  return await db.storage.insertKeyHistory(domain, 'ssh-ed25519 K' + n, new Date(), null);
}

async function content(db: TestDatabase, actor: string, keyId: number, type: string, url: string, n: number) {
  await db.storage.upsertContent({
    type, url, version: 'sha256:' + String(n).repeat(64), actor, author: actor, signature: 'sig',
    signature_verified: true, key_id: keyId, metadata: {},
  });
}

async function blessing(db: TestDatabase, comment: string, post: string, actor: string, status: string) {
  await db.storage.upsertRelationship({ type: BLESSING, source_url: comment, target_url: post, actor, status, signature: null, metadata: {} });
}

async function event(db: TestDatabase, type: string, actor: string, payload: Record<string, unknown> = {}) {
  await db.storage.insertEvent({ type, actor, signature: 'sig', payload, signed_by: actor, principal: actor, authority: 'self' });
}

async function seed(db: TestDatabase) {
  const gk = await register(db, GONE, 1);
  const bk = await register(db, BOB, 2);
  const ck = await register(db, CAROL, 3);
  // A second key, so the whole key history goes, not only the current key.
  await db.exec(`UPDATE ds_key_history SET valid_until = NOW() WHERE id = ${gk}`);
  const gk2 = await db.storage.insertKeyHistory(GONE, 'ssh-ed25519 K1b', new Date(), 'transition');

  // Its content: a post under each key, and a comment on Bob's post.
  await content(db, GONE, gk, 'pub.polis.post', `https://${GONE}/posts/old.md`, 1);
  await content(db, GONE, gk2, 'pub.polis.post', `https://${GONE}/posts/new.md`, 2);
  await content(db, GONE, gk2, 'pub.polis.comment', `https://${GONE}/comments/on-bob.md`, 3);
  await content(db, GONE, gk2, 'pub.polis.comment', `https://${GONE}/comments/on-carol.md`, 4);
  // Others' content: Bob's post, and Bob's and Carol's comments on its post.
  await content(db, BOB, bk, 'pub.polis.post', `https://${BOB}/posts/p.md`, 5);
  await content(db, BOB, bk, 'pub.polis.comment', `https://${BOB}/comments/on-gone.md`, 6);
  await content(db, CAROL, ck, 'pub.polis.comment', `https://${CAROL}/comments/on-gone.md`, 7);
  await content(db, CAROL, ck, 'pub.polis.post', `https://${CAROL}/posts/p.md`, 8);

  // Blessings it made on others' comments to its post (granted, denied), and one waiting on it.
  await blessing(db, `https://${BOB}/comments/on-gone.md`, `https://${GONE}/posts/new.md`, BOB, 'granted');
  await blessing(db, `https://${CAROL}/comments/on-gone.md`, `https://${GONE}/posts/new.md`, CAROL, 'denied');
  await blessing(db, `https://${CAROL}/comments/late.md`, `https://${GONE}/posts/old.md`, CAROL, 'pending');
  // Blessings of ITS comments: Bob decided one (Bob's act, kept); Carol has not decided the other (its request, deleted).
  await blessing(db, `https://${GONE}/comments/on-bob.md`, `https://${BOB}/posts/p.md`, GONE, 'granted');
  await blessing(db, `https://${GONE}/comments/on-carol.md`, `https://${CAROL}/posts/p.md`, GONE, 'pending');
  // Unrelated: a blessing between Bob and Carol.
  await blessing(db, `https://${CAROL}/comments/on-bob.md`, `https://${BOB}/posts/p.md`, CAROL, 'granted');

  // Events: its own, one archived; others', a follow of it among them.
  await event(db, 'pub.polis.post.published', GONE);
  await event(db, 'pub.polis.follow.announced', GONE, { target_domain: BOB });
  await event(db, 'pub.polis.post.published', GONE);
  await event(db, 'pub.polis.follow.announced', BOB, { target_domain: GONE });
  await event(db, 'pub.polis.post.published', CAROL);
  await db.exec(`UPDATE ds_events SET created_at = NOW() - INTERVAL '200 days' WHERE actor = '${GONE}' AND type = 'pub.polis.post.published' AND id = (SELECT MIN(id) FROM ds_events)`);
  await db.exec(`UPDATE ds_events SET created_at = NOW() - INTERVAL '200 days' WHERE actor = '${BOB}'`);
  assertEquals(await db.storage.archiveEvents(90), 2);

  await db.exec(`INSERT INTO admin_rate_limits (domain, endpoint, window_start) VALUES ('${GONE}', 'content-register', date_trunc('hour', NOW())), ('${BOB}', 'content-register', date_trunc('hour', NOW()))`);
}

const col = async (db: TestDatabase, sql: string) => (await db.query<{ v: string }>(sql)).map((r) => r.v).sort();

Deno.test('account deletion - deletes what the site did, in both event tables, and keeps what others did', async () => {
  const db = await openTestDatabase();
  try {
    await seed(db);
    const deleted = await db.storage.deleteAccountRecords('GONE.polis.pub');
    assertEquals(deleted, {
      registration: 1, key_history: 2, content: 4, blessings: 4, events: 2, archived_events: 1, rate_limits: 1,
    });

    assertEquals(await col(db, `SELECT domain AS v FROM ds_registered_sites`), [BOB, CAROL]);
    assertEquals(await col(db, `SELECT domain AS v FROM ds_key_history`), [BOB, CAROL]);
    assertEquals(await col(db, `SELECT url AS v FROM ds_content_metadata`), [
      `https://${BOB}/comments/on-gone.md`, `https://${BOB}/posts/p.md`,
      `https://${CAROL}/comments/on-gone.md`, `https://${CAROL}/posts/p.md`,
    ]);
    assertEquals(await col(db, `SELECT source_url || ' -> ' || target_url AS v FROM ds_relationship_metadata`), [
      `https://${CAROL}/comments/on-bob.md -> https://${BOB}/posts/p.md`,
      `https://${GONE}/comments/on-bob.md -> https://${BOB}/posts/p.md`,
    ]);
    assertEquals(await col(db, `SELECT actor AS v FROM ds_events UNION ALL SELECT actor FROM ds_events_archive`), [BOB, CAROL]);
    assertEquals(await col(db, `SELECT domain AS v FROM admin_rate_limits`), [BOB]);
  } finally {
    await db.close();
  }
});

Deno.test('account deletion - one transaction: a failure part-way leaves everything in place', async () => {
  const db = await openTestDatabase();
  try {
    await seed(db);
    // Make the last-but-one step fail: a trigger that refuses to delete a registration.
    await db.exec(`CREATE FUNCTION refuse_delete() RETURNS TRIGGER AS $$ BEGIN RAISE EXCEPTION 'refused'; END; $$ LANGUAGE plpgsql;
      CREATE TRIGGER tr_refuse BEFORE DELETE ON ds_registered_sites FOR EACH ROW EXECUTE FUNCTION refuse_delete();`);
    let failed = false;
    try {
      await db.storage.deleteAccountRecords(GONE);
    } catch {
      failed = true;
    }
    assertEquals(failed, true);
    assertEquals((await col(db, `SELECT url AS v FROM ds_content_metadata WHERE actor = '${GONE}'`)).length, 4);
    assertEquals((await col(db, `SELECT actor AS v FROM ds_events_archive WHERE actor = '${GONE}'`)).length, 1);
    assertEquals((await col(db, `SELECT id::text AS v FROM ds_relationship_metadata`)).length, 6);
  } finally {
    await db.close();
  }
});

Deno.test('admin POST /sites/delete - deletes and audits the domain and counts; refuses a bad domain; not_found when nothing is held', async () => {
  const db = await openTestDatabase();
  try {
    await seed(db);
    const app = adminRoutes({
      storage: db.storage,
      audit: createAdminAuditLogger({ insertAuditLog: (e) => db.storage.insertAuditLog(e), log: () => {} }),
      parseBody: async (c: Context) => JSON.parse(await c.req.text()) as Record<string, unknown>,
      invalidate: () => {},
      ownHost: 'ds.polis.pub',
      writes: new WritePause(db.storage),
      deleteAccount: (domain) => db.storage.deleteAccountRecords(domain),
    });
    const post = async (body: unknown) => {
      const res = await app.request('/sites/delete', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      return { status: res.status, json: await res.json() as Record<string, unknown> };
    };

    const ok = await post({ domain: GONE });
    assertEquals(ok.status, 200);
    assertEquals((ok.json.deleted as Record<string, number>).archived_events, 1);
    assertEquals((await post({ domain: GONE })).status, 404);
    assertEquals((await post({ domain: 'not a domain' })).status, 400);
    assertEquals((await post({})).status, 400);

    const audit = await db.query<{ action: string; result: string; params: Record<string, unknown> }>(
      `SELECT action, result, params FROM admin_audit_log WHERE action = 'delete_site' ORDER BY id`);
    assertEquals(audit.map((a) => a.result), ['success', 'not_found', 'refused', 'refused']);
    assertEquals(Object.keys(audit[0].params).sort(), ['deleted', 'domain']);
    assertEquals(audit[0].params.domain, GONE);
  } finally {
    await db.close();
  }
});

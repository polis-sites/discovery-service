/**
 * PostgresStorage against a real Postgres (PGlite, see testing/pglite.ts).
 *
 *   deno test --allow-read --allow-net --allow-env --allow-write server/src/postgres-storage_test.ts
 */

import { assertEquals, assertRejects } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import { relationshipVisibleTo } from '../../core/handlers/relationships.ts';
import type { RelationshipRecord } from '../../core/types.ts';
import { openTestDatabase, type TestDatabase } from './testing/pglite.ts';

const BLESSING = 'pub.polis.comment.blessing';

async function withDatabase(fn: (db: TestDatabase) => Promise<void>): Promise<void> {
  const db = await openTestDatabase();
  try {
    await fn(db);
  } finally {
    await db.close();
  }
}

async function seed(db: TestDatabase, source_url: string, target_url: string, actor: string, status: string): Promise<void> {
  await db.storage.upsertRelationship({ type: BLESSING, source_url, target_url, actor, status, signature: null, metadata: {} });
}

Deno.test('PostgresStorage.insertEvent - a schema mismatch throws instead of returning null', async () => {
  await withDatabase(async (db) => {
    const event = {
      type: 'pub.polis.post.published',
      actor: 'alice.example.com',
      signature: 'sig',
      payload: {},
      signed_by: 'alice.example.com',
      principal: 'alice.example.com',
      authority: 'self',
    };
    assertEquals((await db.storage.insertEvent(event))?.actor, 'alice.example.com');

    await db.exec('ALTER TABLE ds_events DROP COLUMN signed_by');
    await assertRejects(() => db.storage.insertEvent(event), Error, 'signed_by');
  });
});

Deno.test('PostgresStorage.queryRelationships - scope_domain', async (t) => {
  await withDatabase(async (db) => {
    // Foreign rows inserted LAST, so under ORDER BY ... id DESC they come
    // first and would fill a page if scoping ran after LIMIT.
    await seed(db, 'https://bob.example.com/c/1.md', 'https://alice.example.com/p/1.md', 'bob.example.com', 'pending');
    await seed(db, 'https://alice.example.com/c/1.md', 'https://erin.example.com/p/1.md', 'alice.example.com', 'denied');
    await seed(db, 'https://ALICE.example.com:8443/c/2.md', 'https://erin.example.com/p/1.md', 'erin.example.com', 'pending');
    await seed(db, 'https://frank.example.com/c/1.md', 'https://dave.example.com/alice.example.com/p.md', 'frank.example.com', 'pending');
    await seed(db, 'https://user@alice.example.com.evil.test/c.md', 'https://dave.example.com/p.md', 'x.example.com', 'pending');
    await seed(db, 'https://carol.example.com/c/granted.md', 'https://dave.example.com/p/1.md', 'carol.example.com', 'granted');
    for (let i = 0; i < 6; i++) {
      await seed(db, `https://carol.example.com/c/${i}.md`, 'https://dave.example.com/p/1.md', 'carol.example.com', i % 2 ? 'denied' : 'pending');
    }
    // Every row the same instant: paging must still neither overlap nor skip.
    await db.exec(`
      ALTER TABLE ds_relationship_metadata DISABLE TRIGGER tr_ds_rel_metadata_bf_update;
      UPDATE ds_relationship_metadata SET updated_at = '2026-09-17T00:00:00Z';
      ALTER TABLE ds_relationship_metadata ENABLE TRIGGER tr_ds_rel_metadata_bf_update;
    `);
    const all = await db.storage.queryRelationships({ type: BLESSING, limit: 100, offset: 0 });
    const expected = all.filter((r) => relationshipVisibleTo(r, 'alice.example.com')).map((r) => r.source_url);

    await t.step('ties on updated_at are broken by id, newest first', () => {
      assertEquals(all.map((r) => r.id), all.map((r) => r.id).sort((a, b) => b - a));
    });

    await t.step('matches relationshipVisibleTo exactly (the reference rule)', async () => {
      const got = await db.storage.queryRelationships({ type: BLESSING, scope_domain: 'alice.example.com', limit: 100, offset: 0 });
      assertEquals(got.map((r) => r.source_url), expected);
      assertEquals(expected.length, 4);
    });

    await t.step('a foreign pending or denied row never appears', async () => {
      for (const status of ['pending', 'denied']) {
        const got = await db.storage.queryRelationships({ type: BLESSING, status, scope_domain: 'alice.example.com', limit: 100, offset: 0 });
        for (const r of got) assertEquals(relationshipVisibleTo(r as RelationshipRecord, 'alice.example.com'), true, r.source_url);
      }
    });

    await t.step('pages are full: scoping runs before LIMIT/OFFSET', async () => {
      const page1 = await db.storage.queryRelationships({ type: BLESSING, scope_domain: 'alice.example.com', limit: 3, offset: 0 });
      const page2 = await db.storage.queryRelationships({ type: BLESSING, scope_domain: 'alice.example.com', limit: 3, offset: 3 });
      assertEquals(page1.length, 3);
      assertEquals(page2.length, 1);
      assertEquals([...page1, ...page2].map((r) => r.source_url), expected);
    });
  });
});

Deno.test('PostgresStorage.getKeyHistory - selects the five public columns only', async () => {
  await withDatabase(async (db) => {
    await db.exec(`
      INSERT INTO ds_registered_sites (domain, registry_url, registration_payload, owner_signature, service_attestation)
      VALUES ('alice.example.com', 'https://alice.example.com', '{}', 'sig', 'att');
    `);
    await db.storage.insertKeyHistory('alice.example.com', 'ssh-ed25519 K0', new Date('2026-03-03T05:35:09Z'), null);
    const rows = await db.storage.getKeyHistory('Alice.Example.com');
    assertEquals(rows.length, 1);
    assertEquals(Object.keys(rows[0]).sort(), ['created_at', 'public_key', 'transition_sig', 'valid_from', 'valid_until']);
    assertEquals(rows[0].valid_from, '2026-03-03T05:35:09.000Z');
  });
});

Deno.test('PostgresStorage.queryContent - ties on updated_at are broken by id, newest first', async () => {
  await withDatabase(async (db) => {
    await db.exec(`
      INSERT INTO ds_registered_sites (domain, registry_url, registration_payload, owner_signature, service_attestation)
      VALUES ('alice.example.com', 'https://alice.example.com', '{}', 'sig', 'att');
    `);
    const keyId = await db.storage.insertKeyHistory('alice.example.com', 'ssh-ed25519 K0', new Date(), null);
    for (let i = 0; i < 5; i++) {
      await db.storage.upsertContent({
        type: 'pub.polis.post',
        url: `https://alice.example.com/p/${i}.md`,
        version: 'sha256:' + String(i).repeat(64),
        actor: 'alice.example.com',
        author: 'alice.example.com',
        signature: 'sig',
        signature_verified: true,
        key_id: keyId,
        metadata: {},
      });
    }
    await db.exec(`
      ALTER TABLE ds_content_metadata DISABLE TRIGGER tr_ds_content_metadata_bf_update;
      UPDATE ds_content_metadata SET updated_at = '2026-09-17T00:00:00Z';
      ALTER TABLE ds_content_metadata ENABLE TRIGGER tr_ds_content_metadata_bf_update;
    `);
    const page = (offset: number) =>
      db.storage.queryContent({ type: 'pub.polis.post', actor: 'alice.example.com', limit: 2, offset, metadataFilters: [] });
    const urls = [...await page(0), ...await page(2), ...await page(4)].map((r) => r.url);
    assertEquals(urls, [4, 3, 2, 1, 0].map((i) => `https://alice.example.com/p/${i}.md`));
  });
});

// ⭐ A post search matches every word at the start of a word of the post's
// title, case-insensitively, whatever its age or author; never inside a word,
// and a word of the caller's is never read as a pattern.
Deno.test('PostgresStorage.queryContent - search matches title word starts across authors', async () => {
  await withDatabase(async (db) => {
    const titles: Record<string, string> = {
      'alice.example.com/a': 'Gardening in Winter',
      'alice.example.com/b': 'Hugo and the static site',
      'bob.example.org/c': 'A winter garden, (old) notes',
      'bob.example.org/d': 'Nothing to see',
    };
    for (const domain of ['alice.example.com', 'bob.example.org']) {
      await db.exec(`
        INSERT INTO ds_registered_sites (domain, registry_url, registration_payload, owner_signature, service_attestation)
        VALUES ('${domain}', 'https://${domain}', '{}', 'sig', 'att');
      `);
    }
    const keys: Record<string, number> = {};
    let i = 0;
    for (const [path, title] of Object.entries(titles)) {
      const domain = path.split('/')[0];
      const keyId = keys[domain] ??= await db.storage.insertKeyHistory(domain, 'ssh-ed25519 K' + i, new Date(), null);
      await db.storage.upsertContent({
        type: 'pub.polis.post',
        url: `https://${path}.md`,
        version: 'sha256:' + String(i++).repeat(64),
        actor: domain,
        author: domain,
        signature: 'sig',
        signature_verified: true,
        key_id: keyId,
        metadata: { title },
      });
    }
    const found = async (search: string) =>
      (await db.storage.queryContent({ type: 'pub.polis.post', limit: 10, offset: 0, metadataFilters: [], search }))
        .map((r) => r.url.replace('https://', '').replace('.md', '')).sort();
    assertEquals(await found('winter'), ['alice.example.com/a', 'bob.example.org/c']);
    assertEquals(await found('WINTER gard'), ['alice.example.com/a', 'bob.example.org/c']);
    assertEquals(await found('go'), []); // not inside 'Hugo'
    assertEquals(await found('(old)'), ['bob.example.org/c']); // read as text
    assertEquals(await found('n.thing'), []); // never as a pattern: '.' is not any character
    assertEquals(await found('old'), ['bob.example.org/c']);
    assertEquals((await found('')).length, 4);
  });
});

// ⭐ Site search matches at the start of a word of the author's name or the
// site's handle, never inside a word and never the shared hosting suffix; an
// exact handle comes first, once.
Deno.test('PostgresStorage.listSites - search matches word starts, never the shared suffix', async () => {
  await withDatabase(async (db) => {
    const sites: [string, string | null][] = [
      ['alice.polis.pub', 'Alice Gopher'],
      ['hugo.polis.pub', 'Hugo'],
      ['go.polis.pub', null],
      ['polisfan.polis.pub', 'Fan'],
      ['example.com', 'Ex Ample'],
      ['carol-go.polis.pub', 'Carol'],
    ];
    for (const [domain, name] of sites) {
      await db.exec(`INSERT INTO ds_registered_sites (domain, registry_url, author_name, registration_payload, owner_signature, service_attestation)
        VALUES ('${domain}', 'https://${domain}', ${name === null ? 'NULL' : `'${name}'`}, '{}', 'sig', 'att')`);
    }
    const find = async (search: string, sort: 'name' | 'activity' = 'name', limit = 50) =>
      (await db.storage.listSites({ search, sort, limit } as never)).rows.map((r) => r.domain);

    // 'go': the exact handle first; a word start in a name or a hyphenated
    // handle; never inside 'Hugo'.
    assertEquals(await find('go'), ['go.polis.pub', 'alice.polis.pub', 'carol-go.polis.pub']);
    // The shared suffix matches nothing; a handle that merely starts with it does.
    assertEquals(await find('polis'), ['polisfan.polis.pub']);
    assertEquals(await find('pub'), []);
    // A two-label domain's handle is its first label; a full domain finds its site.
    assertEquals(await find('example'), ['example.com']);
    assertEquals(await find('alice.polis.pub'), ['alice.polis.pub']);
    // Every word must match; case does not matter; regex characters are the caller's text.
    assertEquals(await find('ALICE gopher'), ['alice.polis.pub']);
    assertEquals(await find('alice hugo'), []);
    assertEquals(await find('.*'), []);
    // By activity too: the exact handle first, then the rest in that sort's order.
    const byActivity = await find('go', 'activity');
    assertEquals(byActivity[0], 'go.polis.pub');
    assertEquals([...byActivity].sort(), ['alice.polis.pub', 'carol-go.polis.pub', 'go.polis.pub']);

    // Paging: the exact handle is on the first page only, never again.
    const page1 = await db.storage.listSites({ search: 'go', sort: 'name', limit: 2 } as never);
    assertEquals(page1.rows.map((r) => r.domain), ['go.polis.pub', 'alice.polis.pub']);
    const page2 = await db.storage.listSites({ search: 'go', sort: 'name', limit: 2, cursor: page1.next_cursor } as never);
    assertEquals(page2.rows.map((r) => r.domain), ['carol-go.polis.pub']);
  });
});

Deno.test('PostgresStorage.queryEvents - newest first pages backwards from before; the default stays oldest first', async () => {
  await withDatabase(async (db) => {
    const ids: string[] = [];
    for (const [type, actor] of [
      ['pub.polis.site.registered', 'a.example.com'],
      ['pub.polis.post.published', 'a.example.com'],
      ['pub.polis.follow.announced', 'b.example.com'],
      ['pub.polis.site.registered', 'c.example.com'],
      ['pub.polis.follow.announced', 'c.example.com'],
    ]) {
      const e = await db.storage.insertEvent({ type, actor, signature: 'sig', payload: {}, signed_by: actor, principal: actor, authority: 'self' });
      ids.push(String(e!.id));
    }
    const events = ['pub.polis.site.registered', 'pub.polis.follow.announced'];

    // The latest two events of these types, newest first.
    const first = await db.storage.queryEvents({ since: '0', limit: 2, types: events, newestFirst: true });
    assertEquals(first.map((e) => String(e.id)), [ids[4], ids[3]]);

    // The next page: older than the last one seen.
    const second = await db.storage.queryEvents({ since: '0', limit: 2, types: events, newestFirst: true, before: ids[3] });
    assertEquals(second.map((e) => String(e.id)), [ids[2], ids[0]]);

    // Without newestFirst, oldest first from since, as every sync relies on; before is ignored.
    const oldest = await db.storage.queryEvents({ since: '0', limit: 2, types: events, before: ids[3] });
    assertEquals(oldest.map((e) => String(e.id)), [ids[0], ids[2]]);
  });
});

// ⭐ The operator's listing limits the directory, content and stream reads to
// the listed sites, by `only` or by `except`, case-insensitively, on every
// sort and page; with no listing every site is read, as before.
Deno.test('PostgresStorage - a listing limits the directory, content and events to the listed sites', async () => {
  await withDatabase(async (db) => {
    const domains = ['real.polis.pub', 'spam.polis.pub', 'other.polis.pub'];
    let i = 0;
    for (const domain of domains) {
      await db.exec(`INSERT INTO ds_registered_sites (domain, registry_url, author_name, registration_payload, owner_signature, service_attestation)
        VALUES ('${domain}', 'https://${domain}', 'Name ${domain}', '{}', 'sig', 'att')`);
      const keyId = await db.storage.insertKeyHistory(domain, 'ssh-ed25519 K' + i, new Date(), null);
      await db.storage.upsertContent({
        type: 'pub.polis.post', url: `https://${domain}/p.md`, version: 'sha256:' + String(i++).repeat(64),
        actor: domain, author: domain, signature: 'sig', signature_verified: true, key_id: keyId, metadata: { title: 'Hello ' + domain },
      });
      await db.storage.insertEvent({ type: 'pub.polis.site.registered', actor: domain, signature: 'sig', payload: {}, signed_by: domain, principal: domain, authority: 'self' });
    }
    const only = { only: ['real.polis.pub', 'other.polis.pub'] };
    const except = { except: ['spam.polis.pub'] };
    const none = { only: [] as string[] };
    const sites = async (f: Record<string, unknown>) =>
      (await db.storage.listSites({ limit: 50, sort: 'name', ...f } as never)).rows.map((r) => r.domain).sort();

    assertEquals(await sites({}), [...domains].sort());
    for (const listing of [only, except]) {
      for (const sort of ['name', 'activity']) {
        assertEquals(await sites({ listing, sort }), ['other.polis.pub', 'real.polis.pub']);
        assertEquals(await sites({ listing, sort, search: 'spam' }), []);
        assertEquals(await sites({ listing, sort, search: 'real' }), ['real.polis.pub']);
      }
    }
    assertEquals(await sites({ listing: none }), []);
    // A domain denied with its subdomains, one of them listed by an earlier rule.
    const under = { except: [], except_under: ['polis.pub'], still_listed: ['real.polis.pub'] };
    assertEquals(await sites({ listing: under }), ['real.polis.pub']);
    assertEquals(await sites({ listing: { except: ['other.polis.pub'], except_under: ['spam.polis.pub', 'lis.pub'], still_listed: [] } }), ['real.polis.pub']);
    assertEquals(await sites({ listing: { only: ['REAL.polis.pub'.toLowerCase()] } }), ['real.polis.pub']);

    // Paging keeps the limit on every page.
    const p1 = await db.storage.listSites({ limit: 1, sort: 'name', listing: except } as never);
    const p2 = await db.storage.listSites({ limit: 1, sort: 'name', listing: except, cursor: p1.next_cursor } as never);
    assertEquals([...p1.rows, ...p2.rows].map((r) => r.domain).sort(), ['other.polis.pub', 'real.polis.pub']);
    assertEquals(p2.next_cursor, null);

    const content = async (listing?: unknown) =>
      (await db.storage.queryContent({ type: 'pub.polis.post', limit: 10, offset: 0, metadataFilters: [], ...(listing ? { listing } : {}) } as never))
        .map((r) => r.actor).sort();
    assertEquals(await content(), [...domains].sort());
    assertEquals(await content(only), ['other.polis.pub', 'real.polis.pub']);
    assertEquals(await content(except), ['other.polis.pub', 'real.polis.pub']);

    const events = async (listing?: unknown) =>
      (await db.storage.queryEvents({ since: '0', limit: 10, newestFirst: true, ...(listing ? { listing } : {}) } as never))
        .map((e) => e.actor).sort();
    assertEquals(await events(), [...domains].sort());
    assertEquals(await events(only), ['other.polis.pub', 'real.polis.pub']);
    assertEquals(await events(none), []);
  });
});

// A projection claim is found by its source and by the display origin it
// names, and stops being live once its issuer registers a withdrawal of it. A
// withdrawal by someone else does not count.
Deno.test('PostgresStorage.listProjections - by source and display, withdrawn claims drop out', async () => {
  await withDatabase(async (db) => {
    for (const d of ['alice.example.com', 'bob.example.com']) {
      await db.exec(`
        INSERT INTO ds_registered_sites (domain, registry_url, registration_payload, owner_signature, service_attestation)
        VALUES ('${d}', 'https://${d}', '{}', 'sig', 'att');
      `);
    }
    const aliceKey = await db.storage.insertKeyHistory('alice.example.com', 'ssh-ed25519 KA', new Date(), null);
    const bobKey = await db.storage.insertKeyHistory('bob.example.com', 'ssh-ed25519 KB', new Date(), null);
    const att = (actor: string, key: number, url: string, metadata: Record<string, unknown>) =>
      db.storage.upsertContent({
        type: 'pub.polis.attestation', url, version: 'sha256:' + 'a'.repeat(64), actor, author: actor,
        signature: 'sig', signature_verified: true, key_id: key, metadata,
      });
    const p1 = 'https://alice.example.com/content/pub.polis.core/attestation/1.json';
    const p2 = 'https://alice.example.com/content/pub.polis.core/attestation/2.json';
    await att('alice.example.com', aliceKey, p1, { predicate: 'pub.polis.attestation.projection', subject: 'https://alice.com', subject_type: 'uri' });
    await att('alice.example.com', aliceKey, p2, { predicate: 'pub.polis.attestation.projection', subject: 'https://old-alice.com', subject_type: 'uri' });
    await att('bob.example.com', bobKey, 'https://bob.example.com/content/pub.polis.core/attestation/3.json',
      { predicate: 'pub.polis.attestation.projection', subject: 'https://alice.com', subject_type: 'uri' });
    // Not a projection: never listed.
    await att('alice.example.com', aliceKey, 'https://alice.example.com/content/pub.polis.core/attestation/4.json',
      { predicate: 'pub.polis.attestation.same-as', subject: 'https://alice.com', subject_type: 'identity' });
    // Alice withdraws p2; Bob "withdraws" p1, which is not his to withdraw.
    await att('alice.example.com', aliceKey, 'https://alice.example.com/content/pub.polis.core/attestation/5.json',
      { predicate: 'pub.polis.attestation.withdrawal', subject: p2, subject_type: 'uri' });
    await att('bob.example.com', bobKey, 'https://bob.example.com/content/pub.polis.core/attestation/6.json',
      { predicate: 'pub.polis.attestation.withdrawal', subject: p1, subject_type: 'uri' });

    const bySource = await db.storage.listProjections({ source: 'alice.example.com' });
    assertEquals(bySource.map((p) => p.display), ['https://alice.com']);
    assertEquals(bySource[0].url, p1);

    const byDisplay = await db.storage.listProjections({ display: 'https://alice.com' });
    assertEquals(byDisplay.map((p) => p.source).sort(), ['alice.example.com', 'bob.example.com']);

    assertEquals(await db.storage.listProjections({ display: 'https://old-alice.com' }), []);

    // Every live claim, withdrawn ones out.
    const all = await db.storage.listProjections({ all: true });
    assertEquals(all.map((p) => p.source + ' ' + p.display).sort(), ['alice.example.com https://alice.com', 'bob.example.com https://alice.com']);
  });
});

Deno.test('PostgresStorage DS key history - a staged handover is published by unstaging, and genesis must be unsigned', async () => {
  await withDatabase(async (db) => {
    await db.exec('DELETE FROM admin_ds_key_history');
    await db.storage.insertDSKeyHistoryRow({ epoch: 0, key_id: 'ds-a', public_key: 'ssh-ed25519 A', valid_from: '2026-02-01T00:00:00.000Z', transition_sig: null, staged: false });
    await db.storage.insertDSKeyHistoryRow({ epoch: 1, key_id: 'ds-b', public_key: 'ssh-ed25519 B', valid_from: '2027-01-15T12:00:00.000Z', transition_sig: 'sig', staged: true });
    let rows = await db.storage.listDSKeyHistory();
    assertEquals(rows.map((r) => [r.epoch, r.key_id, r.staged]), [[0, 'ds-a', false], [1, 'ds-b', true]]);
    // valid_from comes back byte-identical: it is the signed string.
    assertEquals(rows[1].valid_from, '2027-01-15T12:00:00.000Z');
    await db.storage.unstageDSKeyHistory(1);
    await db.storage.deleteStagedDSKeyHistory();
    rows = await db.storage.listDSKeyHistory();
    assertEquals(rows.map((r) => [r.epoch, r.staged]), [[0, false], [1, false]]);
    await assertRejects(() =>
      db.storage.insertDSKeyHistoryRow({ epoch: 2, key_id: 'ds-c', public_key: 'ssh-ed25519 C', valid_from: 'x', transition_sig: null, staged: false })
    );
    await db.exec('DELETE FROM admin_ds_key_history');
  });
});

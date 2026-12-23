/**
 * ds_operator_policies against a real Postgres (PGlite): the position column's
 * migration on a live table, and the placement SQL the admin API relies on.
 *
 *   deno test --allow-read --allow-net --allow-env --allow-write server/src/operator-policies_test.ts
 */

import { assertEquals, assertRejects } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import { UnknownPolicyError } from '../../core/handlers/admin.ts';
import { DS_DEFAULT_OPERATOR_RULES } from '../../core/policy.ts';
import { openTestDatabase, type TestDatabase } from './testing/pglite.ts';

async function withDatabase(fn: (db: TestDatabase) => Promise<void>): Promise<void> {
  const db = await openTestDatabase();
  try {
    await fn(db);
  } finally {
    await db.close();
  }
}

const SEED = [...DS_DEFAULT_OPERATOR_RULES];
const LIST_ALL = 'allow pub.polis.listing from all';

const rules = async (db: TestDatabase) => (await db.storage.getOperatorPolicies()).map((p) => p.policy);

Deno.test('ds_operator_policies - the position migration on a live table keeps every row in its order and leaves updated_at alone, and is idempotent', async () => {
  await withDatabase(async (db) => {
    // The table as production has it before this change: no position column,
    // the seed, then rows appended by the admin API (a block after the allows,
    // the hand-added catch-all listing allow).
    // Production's seed predates the listing catch-all, and has run no step.
    await db.exec(`
      DELETE FROM ds_operator_policies WHERE policy = 'allow pub.polis.listing from all';
      DROP TABLE ds_schema_steps;
      ALTER TABLE ds_operator_policies DROP COLUMN position;
      INSERT INTO ds_operator_policies (policy, reason) VALUES
        ('deny all from all at evil.example', 'spam'),
        ('allow pub.polis.listing from all', 'list by default');
      ALTER TABLE ds_operator_policies DISABLE TRIGGER tr_ds_operator_policies_bf_update;
      UPDATE ds_operator_policies SET updated_at = '2026-01-01T00:00:00Z';
      ALTER TABLE ds_operator_policies ENABLE TRIGGER tr_ds_operator_policies_bf_update;
    `);
    // The hand-added catch-all is kept, and the one-time step adds no second one.
    const order = [...SEED.filter((r) => r !== LIST_ALL), 'deny all from all at evil.example', LIST_ALL];

    for (let boot = 0; boot < 2; boot++) {
      await db.migrate();
      const rows = await db.query<{ id: number; position: number; updated_at: Date }>(
        'SELECT id, position, updated_at FROM ds_operator_policies ORDER BY id',
      );
      assertEquals(rows.map((r) => Number(r.position)), rows.map((r) => Number(r.id)), 'position filled from id');
      assertEquals(rows.every((r) => new Date(r.updated_at).toISOString() === '2026-01-01T00:00:00.000Z'), true, 'updated_at untouched');
      assertEquals(await rules(db), order);
    }
  });
});

Deno.test('ds_operator_policies - a DS with no listing catch-all gets one, last, exactly once, and a removed one is not put back', async () => {
  await withDatabase(async (db) => {
    // Production before this change: its seed and a block, no catch-all, no step run.
    await db.exec(`
      DELETE FROM ds_operator_policies WHERE policy = '${LIST_ALL}';
      DROP TABLE ds_schema_steps;
      ALTER TABLE ds_operator_policies DROP COLUMN position;
      INSERT INTO ds_operator_policies (policy, reason) VALUES ('deny all from all at evil.example', 'spam');
    `);
    await db.migrate();
    const order = [...SEED.filter((r) => r !== LIST_ALL), 'deny all from all at evil.example', LIST_ALL];
    assertEquals(await rules(db), order, 'the catch-all lands last');
    await db.migrate();
    assertEquals(await rules(db), order, 'a second boot adds no second one');

    // The operator removes it: a reboot leaves that decision alone.
    await db.exec(`DELETE FROM ds_operator_policies WHERE policy = '${LIST_ALL}'`);
    await db.migrate();
    assertEquals((await rules(db)).includes(LIST_ALL), false);
  });
});

Deno.test('ds_operator_policies - a fresh install is seeded with the defaults, each with a position', async () => {
  await withDatabase(async (db) => {
    const rows = await db.storage.getOperatorPolicies();
    assertEquals(rows.map((r) => r.policy), SEED);
    assertEquals(rows.map((r) => r.position), rows.map((r) => r.id));
  });
});

Deno.test('ds_operator_policies - placement: first, last and before, and a row with no position reads as its id', async () => {
  await withDatabase(async (db) => {
    const s = db.storage;
    const block = await s.addOperatorPolicy('deny all from all at evil.example', 'spam', { at: 'first' });
    const listAll = await s.addOperatorPolicy('allow pub.polis.listing from all', undefined, { at: 'last' });
    await s.addOperatorPolicy('deny pub.polis.listing from all at spam.example', 'spam', { before: listAll.id });
    assertEquals((await rules(db)).slice(0, 2), ['deny all from all at evil.example', ...SEED.slice(0, 1)]);
    assertEquals((await rules(db)).slice(-2), ['deny pub.polis.listing from all at spam.example', 'allow pub.polis.listing from all']);
    assertEquals(block.position, 0);

    // A row written by an older instance mid-deploy has no position: it reads
    // as last (its id), and the next placement makes it explicit.
    await db.exec(`INSERT INTO ds_operator_policies (policy) VALUES ('deny pub.polis.dm from all')`);
    assertEquals((await rules(db)).at(-1), 'deny pub.polis.dm from all');
    await s.addOperatorPolicy('deny pub.polis.tag from all', undefined, { at: 'last' });
    assertEquals((await rules(db)).slice(-2), ['deny pub.polis.dm from all', 'deny pub.polis.tag from all']);
    assertEquals((await db.query('SELECT 1 FROM ds_operator_policies WHERE position IS NULL')).length, 0);

    // Moving a row changes its position only, never what it says or its updated_at.
    const [{ updated_at }] = await db.query<{ updated_at: Date }>(`SELECT updated_at FROM ds_operator_policies WHERE id = ${listAll.id}`);
    assertEquals(await s.updateOperatorPolicy(listAll.id, { placement: { at: 'first' } }), true);
    assertEquals((await rules(db))[0], 'allow pub.polis.listing from all');
    const [moved] = await db.query<{ updated_at: Date }>(`SELECT updated_at FROM ds_operator_policies WHERE id = ${listAll.id}`);
    assertEquals(new Date(moved.updated_at).getTime(), new Date(updated_at).getTime());
    assertEquals(await s.updateOperatorPolicy(listAll.id, { placement: { before: block.id } }), true);
    assertEquals((await rules(db))[0], 'allow pub.polis.listing from all');
    assertEquals(await s.updateOperatorPolicy(listAll.id, { placement: { at: 'last' } }), true);
    assertEquals((await rules(db)).at(-1), 'allow pub.polis.listing from all');

    // Positions stay distinct, so the order is total.
    const positions = (await s.getOperatorPolicies()).map((p) => p.position);
    assertEquals(new Set(positions).size, positions.length);

    // The admin listing pages in the same order.
    const page1 = await s.listOperatorPolicies({ limit: 3 });
    const last = page1[2];
    const page2 = await s.listOperatorPolicies({ limit: 100, after: { position: last.position, id: last.id } });
    assertEquals([...page1, ...page2].map((p) => p.policy), await rules(db));
  });
});

Deno.test('ds_operator_policies - a missing id: update and remove say so and change nothing; before an unknown id throws', async () => {
  await withDatabase(async (db) => {
    const s = db.storage;
    const before = await rules(db);
    assertEquals(await s.updateOperatorPolicy(9999, { active: false }), false);
    assertEquals(await s.removeOperatorPolicy(9999), false);
    await assertRejects(() => s.addOperatorPolicy('deny pub.polis.post from all', undefined, { before: 9999 }), UnknownPolicyError);
    assertEquals(await rules(db), before);
    const [first] = await s.getOperatorPolicies();
    assertEquals(await s.removeOperatorPolicy(first.id), true);
  });
});

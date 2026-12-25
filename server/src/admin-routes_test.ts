/**
 * The admin routes against a real Postgres (PGlite): every write records its
 * actual outcome in admin_audit_log (success, refused, not_found), and a
 * refused or phantom write changes no rule.
 *
 *   deno test --allow-read --allow-net --allow-env --allow-write server/src/admin-routes_test.ts
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import type { Context } from 'jsr:@hono/hono@4.13.8';

import { adminRoutes } from './admin-routes.ts';
import { createAdminAuditLogger } from './admin-audit.ts';
import { WritePause } from './write-pause.ts';
import { openTestDatabase, type TestDatabase } from './testing/pglite.ts';

interface AuditRow {
  action: string;
  result: string;
  detail: string | null;
  params: Record<string, unknown>;
}

async function withAdmin(fn: (t: {
  db: TestDatabase;
  call: (method: string, path: string, body?: unknown) => Promise<{ status: number; json: Record<string, unknown> }>;
  audit: () => Promise<AuditRow[]>;
  rules: () => Promise<string[]>;
}) => Promise<void>): Promise<void> {
  const db = await openTestDatabase();
  try {
    const app = adminRoutes({
      storage: db.storage,
      audit: createAdminAuditLogger({ insertAuditLog: (e) => db.storage.insertAuditLog(e), log: () => {} }),
      parseBody: async (c: Context) => {
        try {
          return JSON.parse(await c.req.text()) as Record<string, unknown>;
        } catch {
          return c.json({ error: 'Invalid JSON' }, 400);
        }
      },
      invalidate: () => {},
      ownHost: 'ds.polis.pub',
      writes: new WritePause(db.storage),
      deleteAccount: (domain) => db.storage.deleteAccountRecords(domain),
    });
    const call = async (method: string, path: string, body?: unknown) => {
      const res = await app.request(path, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
      });
      return { status: res.status, json: await res.json() as Record<string, unknown> };
    };
    const audit = async () => {
      const rows = await db.query<AuditRow>('SELECT action, result, detail, params FROM admin_audit_log ORDER BY id');
      return rows.filter((r) => r.action !== 'get_policies');
    };
    const rules = async () => (await db.storage.getOperatorPolicies()).map((p) => p.policy);
    await fn({ db, call, audit, rules });
  } finally {
    await db.close();
  }
}

const last = async (audit: () => Promise<AuditRow[]>) => {
  const rows = await audit();
  return rows[rows.length - 1];
};

Deno.test('admin POST /policies - success, refused (invalid rule, bad placement, bad body) and not_found (before), each audited', async () => {
  await withAdmin(async ({ call, audit, rules }) => {
    const seeded = await rules();

    const ok = await call('POST', '/policies', { policy: 'deny pub.polis.listing from all at spam.example', reason: 'spam' });
    assertEquals(ok.status, 200);
    assertEquals((await rules())[0], 'deny pub.polis.listing from all at spam.example');
    assertEquals([(await last(audit)).action, (await last(audit)).result], ['policy_add', 'success']);

    for (const body of [
      { policy: 'emit pub.polis.post from all' },
      { policy: 'not a rule' },
      { policy: 'deny pub.polis.post from all', position: 'top' },
      { policy: 'deny pub.polis.post from all', reason: 7 },
      'not json',
    ]) {
      const r = await call('POST', '/policies', body);
      assertEquals(r.status, 400, JSON.stringify(body));
      assertEquals([(await last(audit)).action, (await last(audit)).result], ['policy_add', 'refused'], JSON.stringify(body));
    }

    const missing = await call('POST', '/policies', { policy: 'deny pub.polis.post from all', before: 9999 });
    assertEquals(missing.status, 404);
    assertEquals((await last(audit)).result, 'not_found');

    assertEquals(await rules(), ['deny pub.polis.listing from all at spam.example', ...seeded]);
  });
});

Deno.test('admin PATCH /policies/:id - success, refused and not_found, each audited, and a refused PATCH changes nothing', async () => {
  await withAdmin(async ({ db, call, audit, rules }) => {
    const [first] = await db.storage.getOperatorPolicies();

    assertEquals((await call('PATCH', `/policies/${first.id}`, { active: false })).status, 200);
    assertEquals((await last(audit)).result, 'success');
    assertEquals((await call('PATCH', `/policies/${first.id}`, { position: 'last' })).status, 200);
    assertEquals((await rules()).at(-1), first.policy);

    const before = JSON.stringify(await db.storage.getOperatorPolicies());
    for (const [body, status, result] of [
      [{ policy: 'allow' }, 400, 'refused'],
      [{ active: 'no' }, 400, 'refused'],
      [{}, 400, 'refused'],
      [{ before: 9999 }, 404, 'not_found'],
    ] as const) {
      const r = await call('PATCH', `/policies/${first.id}`, body);
      assertEquals(r.status, status, JSON.stringify(body));
      assertEquals([(await last(audit)).action, (await last(audit)).result], ['policy_update', result]);
    }
    const phantom = await call('PATCH', '/policies/9999', { active: false });
    assertEquals(phantom.status, 404);
    assertEquals((await last(audit)).result, 'not_found');
    const badId = await call('PATCH', '/policies/abc', { active: false });
    assertEquals(badId.status, 400);
    assertEquals((await last(audit)).result, 'refused');
    assertEquals(JSON.stringify(await db.storage.getOperatorPolicies()), before);

    // A rewrite is validated with the operator parser and stored.
    assertEquals((await call('PATCH', `/policies/${first.id}`, { policy: 'allow pub.polis.listing from all' })).status, 200);
    assertEquals((await rules()).at(-1), 'allow pub.polis.listing from all');
  });
});

Deno.test('admin DELETE /policies/:id - success, not_found and refused, each audited', async () => {
  await withAdmin(async ({ db, call, audit, rules }) => {
    const [first] = await db.storage.getOperatorPolicies();
    const count = (await rules()).length;

    assertEquals((await call('DELETE', `/policies/${first.id}`)).status, 200);
    const done = await last(audit);
    assertEquals([done.action, done.result, done.params.removed_rule], ['policy_remove', 'success', first.policy]);

    assertEquals((await call('DELETE', `/policies/${first.id}`)).status, 404);
    assertEquals((await last(audit)).result, 'not_found');
    assertEquals((await call('DELETE', '/policies/0')).status, 400);
    assertEquals((await last(audit)).result, 'refused');
    assertEquals((await rules()).length, count - 1);
  });
});

Deno.test('admin POST and DELETE /block/domain - success, refused and not_found, each audited; the block goes first', async () => {
  await withAdmin(async ({ call, audit, rules }) => {
    const ok = await call('POST', '/block/domain', { domain: 'Evil.Example', reason: 'spam' });
    assertEquals(ok.status, 200);
    assertEquals((await rules())[0], 'deny all from all at evil.example');
    assertEquals([(await last(audit)).action, (await last(audit)).result], ['block_domain', 'success']);

    const before = await rules();
    for (const body of [{}, { domain: '' }, { domain: 'two words' }, { domain: 'evil.example', reason: ['x'] }]) {
      assertEquals((await call('POST', '/block/domain', body)).status, 400, JSON.stringify(body));
      assertEquals([(await last(audit)).action, (await last(audit)).result], ['block_domain', 'refused']);
    }
    assertEquals(await rules(), before);

    assertEquals((await call('DELETE', '/block/domain', { domain: 'evil.example' })).status, 200);
    assertEquals([(await last(audit)).action, (await last(audit)).result], ['unblock_domain', 'success']);
    assertEquals((await call('DELETE', '/block/domain', { domain: 'evil.example' })).status, 404);
    assertEquals((await last(audit)).result, 'not_found');
    assertEquals((await call('DELETE', '/block/domain', {})).status, 400);
    assertEquals((await last(audit)).result, 'refused');
  });
});

Deno.test('admin POST /stream/purge - refused without a filter, audited', async () => {
  await withAdmin(async ({ call, audit }) => {
    assertEquals((await call('POST', '/stream/purge', {})).status, 400);
    assertEquals([(await last(audit)).action, (await last(audit)).result], ['purge_events', 'refused']);
    assertEquals((await call('POST', '/stream/purge', { actor: 'spam.example' })).status, 200);
    assertEquals((await last(audit)).result, 'success');
  });
});

Deno.test('admin GET /policies and /listing - the rules in evaluation order, and what the directory lists', async () => {
  await withAdmin(async ({ call }) => {
    await call('POST', '/policies', { policy: 'allow pub.polis.listing from all' });
    await call('POST', '/policies', { policy: 'deny pub.polis.listing from all at spam.example' });
    const list = await call('GET', '/policies');
    const policies = list.json.policies as Array<{ policy: string; position: number }>;
    assertEquals(policies[0].policy, 'deny pub.polis.listing from all at spam.example');
    assertEquals(policies.at(-1)?.policy, 'allow pub.polis.listing from all');
    assertEquals((await call('GET', '/listing')).json, { filter: { except: ['spam.example'] } });
  });
});

Deno.test('admin /block/domain - subdomains blocks and unblocks the domain with everything under it, and a block over the hosted sites is refused and audited', async () => {
  await withAdmin(async ({ call, audit, rules }) => {
    const seeded = await rules();
    const no = await call('POST', '/block/domain', { domain: 'polis.pub', subdomains: true, reason: 'oops' });
    assertEquals([no.status, (await last(audit)).result], [400, 'refused']);
    assertEquals((await call('POST', '/block/domain', { domain: 'spam.example.com', subdomains: 'yes' })).status, 400);
    assertEquals(await rules(), seeded);

    const ok = await call('POST', '/block/domain', { domain: 'spam.example.com', subdomains: true, reason: 'flood' });
    assertEquals([ok.status, ok.json.rule], [200, 'deny all from all at *.spam.example.com']);
    assertEquals((await last(audit)).params.subdomains, true);
    assertEquals((await call('GET', '/listing')).json, {
      filter: { except: [], except_under: ['spam.example.com'], still_listed: [] },
    });
    assertEquals((await call('DELETE', '/block/domain', { domain: 'spam.example.com' })).status, 404);
    assertEquals((await call('DELETE', '/block/domain', { domain: 'spam.example.com', subdomains: true })).status, 200);
    assertEquals(await rules(), seeded);
  });
});

Deno.test('admin /writes - pausing needs a reason, the state reads back, and each change is audited', async () => {
  await withAdmin(async ({ call, audit }) => {
    assertEquals((await call('GET', '/writes')).json, { paused: false });
    for (const body of [{}, { reason: ' ' }, { reason: 7 }, 'not json']) {
      assertEquals((await call('POST', '/writes/pause', body)).status, 400, JSON.stringify(body));
      assertEquals([(await last(audit)).action, (await last(audit)).result], ['writes_pause', 'refused']);
    }
    assertEquals((await call('GET', '/writes')).json, { paused: false });

    const on = await call('POST', '/writes/pause', { reason: 'flood' });
    assertEquals([on.status, on.json.paused, on.json.reason], [200, true, 'flood']);
    assertEquals([(await last(audit)).result, (await last(audit)).params.reason], ['success', 'flood']);
    // Again: the reason changes, the start does not.
    const again = await call('POST', '/writes/pause', { reason: 'flood, still' });
    assertEquals([again.json.reason, again.json.since], ['flood, still', on.json.since]);
    assertEquals((await call('GET', '/writes')).json, again.json);

    assertEquals((await call('POST', '/writes/resume', { reason: 'over' })).json, { paused: false, changed: true });
    assertEquals([(await last(audit)).action, (await last(audit)).params.reason], ['writes_resume', 'over']);
    assertEquals((await call('POST', '/writes/resume', {})).json, { paused: false, changed: false });
    assertEquals((await call('GET', '/writes')).json, { paused: false });
  });
});

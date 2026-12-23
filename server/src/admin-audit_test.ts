/**
 * The admin audit trail records which operator key authenticated.
 *
 *   deno test --allow-env --allow-read server/src/admin-audit_test.ts
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { Hono } from 'jsr:@hono/hono@4.13.8';

import { createAdminAuditLogger } from './admin-audit.ts';
import { operatorAuth } from './middleware/operator.ts';
import { operatorKeyCheck } from './operator-key.ts';

Deno.test('admin audit - each entry names the operator key index that authenticated, never the key', async () => {
  const stdout: Array<{ source: string; action: string; params: Record<string, unknown> }> = [];
  const rows: Array<{ action: string; params: Record<string, unknown> }> = [];
  const logAdminAction = createAdminAuditLogger({
    insertAuditLog: (entry) => {
      rows.push(entry);
      return Promise.resolve();
    },
    log: (source, action, params) => stdout.push({ source, action, params }),
  });

  const app = new Hono();
  app.use('*', operatorAuth(operatorKeyCheck({
    keys: () => 'old-key,new-key',
    client: () => Promise.resolve('client:test'),
    refused: () => Promise.resolve(),
  })));
  app.post('/policies', async (c) => {
    await logAdminAction(c, 'policy_add', { policy: 'deny all from all at evil.com' }, '203.0.113.9', 'success');
    return c.json({ ok: true });
  });

  for (const key of ['old-key', 'new-key']) {
    const res = await app.request('/policies', { method: 'POST', headers: { Authorization: `Bearer ${key}` } });
    assertEquals(res.status, 200);
  }

  assertEquals(stdout.map((l) => [l.source, l.params.operator_key_index]), [['admin', 0], ['admin', 1]]);
  assertEquals(rows.map((r) => r.params.operator_key_index), [0, 1]);
  const everything = JSON.stringify([stdout, rows]);
  assertEquals(everything.includes('old-key') || everything.includes('new-key'), false);
});

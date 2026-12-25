/**
 * The operator admin API (/v1/admin/*): routes over the core admin handlers.
 *
 * ⛔ EVERY WRITE IS AUDITED WITH ITS ACTUAL OUTCOME: `success`, `refused` (an
 * invalid request, 400) or `not_found` (an id or domain with no row, 404).
 * A refused or phantom write changes nothing, and admin_audit_log says so,
 * because the operator's decisions are read back from these rows.
 *
 * Mounted by index.ts behind the operator auth and the admin rate limit; kept
 * apart from it so the routes can be tested against a real database
 * (admin-routes_test.ts) without booting the service.
 */

import { Hono, type Context } from 'jsr:@hono/hono@4.13.8';

import type { StorageAdapter } from '../../core/storage.ts';
import { getClientIP } from '../../core/validation.ts';
import { listingFilterFromPolicies } from '../../core/listing.ts';
import {
  addOperatorPolicy,
  blockDomain,
  getOperatorPolicies,
  isRefusal,
  listOperatorPolicies,
  purgeEvents,
  removeOperatorPolicy,
  unblockDomain,
  updateOperatorPolicy,
  validateReason,
  type AdminRefusal,
} from '../../core/handlers/admin.ts';
import type { AdminAuditLogger } from './admin-audit.ts';
import type { AccountDeletion } from './postgres-storage.ts';
import type { WritePause } from './write-pause.ts';
import { isValidDomain } from '../../core/validation.ts';

export interface AdminRouteDeps {
  storage: StorageAdapter;
  audit: AdminAuditLogger;
  /** The service's JSON body reader: a parsed object, or the error Response to send. */
  parseBody: (c: Context) => Promise<Record<string, unknown> | Response>;
  /** Drop the in-memory operator-policy cache after a write. */
  invalidate: () => void;
  /** This service's own host name: no rule may cover it with its subdomains (validateOperatorRule). */
  ownHost: string;
  /** The write pause (write-pause.ts). */
  writes: WritePause;
  /** Delete what a site did, for an account deletion (PostgresStorage.deleteAccountRecords). */
  deleteAccount: (domain: string) => Promise<AccountDeletion>;
}

export function adminRoutes(deps: AdminRouteDeps): Hono {
  const { storage, audit, invalidate, ownHost, writes } = deps;
  const admin = new Hono();

  /** Read a JSON body; an unreadable one is audited as refused. */
  async function body(c: Context, action: string): Promise<Record<string, unknown> | Response> {
    const b = await deps.parseBody(c);
    if (b instanceof Response) {
      await audit(c, action, {}, getClientIP(c.req.raw), 'refused', `unreadable body (${b.status})`);
    }
    return b;
  }

  async function refuse(c: Context, action: string, params: Record<string, unknown>, r: AdminRefusal): Promise<Response> {
    await audit(c, action, params, getClientIP(c.req.raw), r.outcome, r.error);
    return c.json({ error: r.error }, r.status);
  }

  function policyId(c: Context): number | null {
    const raw = c.req.param('id') ?? '';
    if (!/^\d+$/.test(raw)) return null;
    const id = parseInt(raw, 10);
    return id > 0 ? id : null;
  }

  // ── Policy CRUD ──────────────────────────────────────────────────────

  admin.get('/policies', async (c) => {
    const limitParam = c.req.query('limit');
    const cursorParam = c.req.query('cursor');
    const limit = limitParam ? parseInt(limitParam, 10) : undefined;
    const result = await listOperatorPolicies(storage, { limit, cursor: cursorParam });
    await audit(
      c, 'get_policies',
      { count: result.policies.length, cursor: cursorParam ?? '', has_more: result.has_more },
      getClientIP(c.req.raw), 'success',
    );
    return c.json(result);
  });

  // What the directory lists under the current rules, read from the table
  // (not the cache): `only` (these listed, the rest not) or `except` (every
  // site but these).
  admin.get('/listing', async (c) => {
    const filter = listingFilterFromPolicies(await getOperatorPolicies(storage));
    return c.json({ filter });
  });

  admin.post('/policies', async (c) => {
    const b = await body(c, 'policy_add');
    if (b instanceof Response) return b;
    const params = { policy: b.policy, reason: b.reason, position: b.position, before: b.before };

    const before = await getOperatorPolicies(storage);
    const result = await addOperatorPolicy(storage, ownHost, b.policy, b.reason, { position: b.position, before: b.before });
    if (isRefusal(result)) return await refuse(c, 'policy_add', params, result);
    invalidate();
    const after = await getOperatorPolicies(storage);

    await audit(c, 'policy_add', {
      ...params,
      id: result.id,
      at_position: result.position,
      before_count: before.length,
      after_count: after.length,
      diff: { added: [result.rule] },
    }, getClientIP(c.req.raw), 'success');
    return c.json(result);
  });

  admin.delete('/policies/:id', async (c) => {
    const id = policyId(c);
    if (id === null) {
      return await refuse(c, 'policy_remove', { id: c.req.param('id') }, { error: 'Invalid policy ID', status: 400, outcome: 'refused' });
    }
    const before = await getOperatorPolicies(storage);
    const removedPolicy = before.find((p) => p.id === id);
    const result = await removeOperatorPolicy(storage, id);
    if (isRefusal(result)) return await refuse(c, 'policy_remove', { id }, result);
    invalidate();
    const after = await getOperatorPolicies(storage);

    await audit(c, 'policy_remove', {
      id,
      removed_rule: removedPolicy?.policy,
      before_count: before.length,
      after_count: after.length,
      diff: { removed: removedPolicy ? [removedPolicy.policy] : [] },
    }, getClientIP(c.req.raw), 'success');
    return c.json(result);
  });

  admin.patch('/policies/:id', async (c) => {
    const id = policyId(c);
    if (id === null) {
      return await refuse(c, 'policy_update', { id: c.req.param('id') }, { error: 'Invalid policy ID', status: 400, outcome: 'refused' });
    }
    const b = await body(c, 'policy_update');
    if (b instanceof Response) return b;
    const params = { id, active: b.active, policy: b.policy, reason: b.reason, position: b.position, before: b.before };

    const previous = (await getOperatorPolicies(storage)).find((p) => p.id === id);
    const result = await updateOperatorPolicy(storage, ownHost, id, b);
    if (isRefusal(result)) return await refuse(c, 'policy_update', params, result);
    invalidate();

    await audit(c, 'policy_update', { ...params, previous_rule: previous?.policy }, getClientIP(c.req.raw), 'success');
    return c.json(result);
  });

  // ── Convenience: domain block/unblock ────────────────────────────────

  admin.post('/block/domain', async (c) => {
    const b = await body(c, 'block_domain');
    if (b instanceof Response) return b;
    const params = { domain: b.domain, subdomains: b.subdomains, reason: b.reason };

    const result = await blockDomain(storage, ownHost, b.domain, b.reason, b.subdomains);
    if (isRefusal(result)) return await refuse(c, 'block_domain', params, result);
    invalidate();

    await audit(c, 'block_domain', { ...params, id: result.id, at_position: result.position }, getClientIP(c.req.raw), 'success');
    return c.json(result);
  });

  admin.delete('/block/domain', async (c) => {
    const b = await body(c, 'unblock_domain');
    if (b instanceof Response) return b;

    const params = { domain: b.domain, subdomains: b.subdomains };

    const result = await unblockDomain(storage, b.domain, b.subdomains);
    if (isRefusal(result)) return await refuse(c, 'unblock_domain', params, result);
    invalidate();

    await audit(c, 'unblock_domain', { ...params, removed: result.removed }, getClientIP(c.req.raw), 'success');
    return c.json(result);
  });

  // ── Pause and resume public writes ───────────────────────────────────
  // Pausing while paused changes the reason and keeps the start; resuming
  // while open succeeds and says nothing changed.

  admin.get('/writes', async (c) => c.json(await writes.stored()));

  admin.post('/writes/pause', async (c) => {
    const b = await body(c, 'writes_pause');
    if (b instanceof Response) return b;
    const reason = validateReason(b.reason);
    if (isRefusal(reason)) return await refuse(c, 'writes_pause', { reason: b.reason }, reason);
    if (!reason?.trim()) {
      return await refuse(c, 'writes_pause', {}, { error: 'reason is required: say why writes are paused', status: 400, outcome: 'refused' });
    }
    const state = await writes.pause(reason.trim());
    await audit(c, 'writes_pause', { reason: reason.trim() }, getClientIP(c.req.raw), 'success');
    return c.json(state);
  });

  admin.post('/writes/resume', async (c) => {
    const b = await body(c, 'writes_resume');
    if (b instanceof Response) return b;
    const reason = validateReason(b.reason);
    if (isRefusal(reason)) return await refuse(c, 'writes_resume', { reason: b.reason }, reason);
    const { changed } = await writes.resume();
    await audit(c, 'writes_resume', { reason, changed }, getClientIP(c.req.raw), 'success');
    return c.json({ paused: false, changed });
  });

  // ── Account deletion ─────────────────────────────────────────────────
  // Called by an operator (polis.pub's, when one of its hosted accounts is
  // deleted under its privacy policy); any DS operator may use it for a site.
  // ⛔ Deletes everything the DS holds that the site DID, in one transaction,
  // and keeps what others did (PostgresStorage.deleteAccountRecords; the
  // public statement is docs/ds/what-it-knows.md). For a polis.pub account
  // deletion: a site's own `polis unregister` removes only its registration.
  // Audited with the domain and the row counts, nothing else.

  admin.post('/sites/delete', async (c) => {
    const b = await body(c, 'delete_site');
    if (b instanceof Response) return b;
    const domain = typeof b.domain === 'string' ? b.domain.trim().toLowerCase() : '';
    if (!domain || !isValidDomain(domain)) {
      return refuse(c, 'delete_site', { domain: b.domain }, { error: 'domain must be a valid domain name', status: 400, outcome: 'refused' });
    }
    const deleted = await deps.deleteAccount(domain);
    if (Object.values(deleted).every((n) => n === 0)) {
      return refuse(c, 'delete_site', { domain }, { error: 'The discovery service holds nothing for this domain', status: 404, outcome: 'not_found' });
    }
    await audit(c, 'delete_site', { domain, deleted }, getClientIP(c.req.raw), 'success');
    return c.json({ domain, deleted });
  });

  // ── Stream purge (kept — event data cleanup, not policy) ─────────────

  admin.post('/stream/purge', async (c) => {
    const b = await body(c, 'purge_events');
    if (b instanceof Response) return b;
    const result = await purgeEvents(storage, b);
    if ('error' in result) {
      await audit(c, 'purge_events', b, getClientIP(c.req.raw), 'refused', result.error);
      return c.json({ error: result.error }, result.status as 400);
    }
    await audit(c, 'purge_events', b, getClientIP(c.req.raw), 'success', `purged ${result.purged_count} events`);
    return c.json(result);
  });

  return admin;
}

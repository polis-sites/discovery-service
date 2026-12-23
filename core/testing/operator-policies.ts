/**
 * An in-memory ds_operator_policies for the mock storage adapters: the same
 * order and placement rules as PostgresStorage (server/src/postgres-storage.ts),
 * which postgres-storage_test.ts checks against a real Postgres.
 */

import {
  type OperatorPolicy,
  type OperatorPolicyChanges,
  type PolicyPlacement,
  UnknownPolicyError,
} from '../handlers/admin.ts';

export class InMemoryOperatorPolicies {
  rows: OperatorPolicy[] = [];
  private nextId = 1;

  /** Evaluation order: position ascending, ties by id. */
  ordered(): OperatorPolicy[] {
    return [...this.rows].sort((a, b) => a.position - b.position || a.id - b.id);
  }

  private place(placement: PolicyPlacement, moving?: number): number {
    const others = this.rows.filter((p) => p.id !== moving);
    if ('before' in placement) {
      const target = this.rows.find((p) => p.id === placement.before);
      if (!target) throw new UnknownPolicyError(placement.before);
      const pos = target.position;
      if (placement.before === moving) return pos;
      for (const p of others) if (p.position >= pos) p.position++;
      return pos;
    }
    if (others.length === 0) return 1;
    const positions = others.map((p) => p.position);
    return placement.at === 'first' ? Math.min(...positions) - 1 : Math.max(...positions) + 1;
  }

  add(policy: string, reason?: string, placement: PolicyPlacement = { at: 'last' }): { id: number; position: number } {
    const position = this.place(placement);
    const id = this.nextId++;
    const now = new Date().toISOString();
    this.rows.push({ id, position, active: true, policy, reason: reason ?? null, created_at: now, updated_at: now });
    return { id, position };
  }

  remove(id: number): boolean {
    const before = this.rows.length;
    this.rows = this.rows.filter((p) => p.id !== id);
    return this.rows.length < before;
  }

  removeByRule(rule: string): number {
    const target = rule.toLowerCase();
    const before = this.rows.length;
    this.rows = this.rows.filter((p) => p.policy.toLowerCase() !== target);
    return before - this.rows.length;
  }

  update(id: number, changes: OperatorPolicyChanges): boolean {
    const row = this.rows.find((p) => p.id === id);
    if (!row) return false;
    if (changes.placement) row.position = this.place(changes.placement, id);
    if (changes.active !== undefined) row.active = changes.active;
    if (changes.policy !== undefined) row.policy = changes.policy;
    if (changes.reason !== undefined) row.reason = changes.reason;
    return true;
  }

  list(opts: { limit: number; after?: { position: number; id: number } }): OperatorPolicy[] {
    const a = opts.after;
    return this.ordered()
      .filter((p) => !a || p.position > a.position || (p.position === a.position && p.id > a.id))
      .slice(0, opts.limit);
  }
}

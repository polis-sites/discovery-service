/**
 * What a query may ask for, checked before it reaches the database. A value of
 * the wrong kind used to fail there and come back as a 500.
 */

import type { StreamQueryFilters } from '../../core/types.ts';
import { parseStreamSince } from '../../core/validation.ts';

/** The most entries in a batch query's `types` or `actors`. */
const MAX_LIST = 1000;

/**
 * A time given in a query, as ISO 8601; null when it is not one, undefined when
 * absent. A date alone is midnight UTC.
 */
export function parseQueryTime(raw: string | undefined): string | null | undefined {
  if (raw === undefined || raw === '') return undefined;
  if (!/^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?(Z|[+-]\d{2}:\d{2}))?$/.test(raw)) return null;
  const t = new Date(raw);
  // Postgres has no year 0.
  return isNaN(t.getTime()) || t.getUTCFullYear() < 1 ? null : t.toISOString();
}

/** One entry of POST /v1/stream/batch, or what is wrong with it. */
export function parseBatchQuery(raw: unknown, maxLimit: number): StreamQueryFilters | { error: string } {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return { error: ' must be an object' };
  const q = raw as Record<string, unknown>;

  const since = parseStreamSince(q.since as string | undefined);
  if (since === null) return { error: '.since must be a non-negative integer' };

  let limit = maxLimit;
  if (q.limit !== undefined && q.limit !== null && q.limit !== 0) {
    if (typeof q.limit !== 'number' || !Number.isInteger(q.limit) || q.limit < 1) {
      return { error: '.limit must be a positive integer' };
    }
    limit = Math.min(q.limit, maxLimit);
  }
  for (const name of ['types', 'actors'] as const) {
    const v = q[name];
    if (v === undefined || v === null) continue;
    if (!Array.isArray(v) || v.length > MAX_LIST || v.some((x) => typeof x !== 'string')) {
      return { error: `.${name} must be a list of at most ${MAX_LIST} strings` };
    }
  }
  for (const name of ['targetDomain', 'sourceDomain', 'involvedDomain'] as const) {
    const v = q[name];
    if (v !== undefined && v !== null && typeof v !== 'string') return { error: `.${name} must be a string` };
  }
  return {
    since,
    limit,
    types: (q.types ?? undefined) as string[] | undefined,
    actors: (q.actors ?? undefined) as string[] | undefined,
    targetDomain: (q.targetDomain ?? undefined) as string | undefined,
    sourceDomain: (q.sourceDomain ?? undefined) as string | undefined,
    involvedDomain: (q.involvedDomain ?? undefined) as string | undefined,
  };
}

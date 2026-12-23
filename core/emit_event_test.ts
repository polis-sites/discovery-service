/**
 * emitEvent's failure contract.
 *
 * A failed insert is LOGGED LOUDLY and the primary operation still succeeds:
 * the stream is a convenience, never a dependency, and a request that failed
 * after its write had committed would leave state nothing can repair — the
 * sharp case being a key rotation the DS has recorded and the site can never
 * sign with. What C10 fixed is the silence: before it, a failed insert left no
 * trace at all.
 *
 *   deno test --no-lock --allow-read core/emit_event_test.ts
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import type { StorageAdapter } from './storage.ts';
import { emitEvent, invalidateDSPolicies, setDSPolicies, type LogFn } from './stream.ts';

function storageWhoseInsert(fails: Error): StorageAdapter {
  const impl: Partial<StorageAdapter> = {
    getOperatorPolicies: () => Promise.resolve([]),
    insertEvent: () => Promise.reject(fails),
  };
  return new Proxy({} as StorageAdapter, {
    get(_t, prop: string) {
      if (prop in impl) return (impl as Record<string, unknown>)[prop];
      return () => {
        throw new Error(`storage.${prop} called but not stubbed`);
      };
    },
  });
}

Deno.test('emitEvent - an insert failure is logged as db/event_insert_failed, never silent', async () => {
  invalidateDSPolicies();
  setDSPolicies([]);
  const calls: Array<{ source: string; action: string; params: Record<string, unknown>; result: string; detail?: string }> = [];
  const log: LogFn = (source, action, params, result, detail) => calls.push({ source, action, params, result, detail });
  const storage = storageWhoseInsert(new Error('column "signed_by" of relation "ds_events" does not exist'));

  const id = await emitEvent(storage, 'pub.polis.post.published', 'alice.polis.pub', 'alice.polis.pub', 'sig', {}, log);

  // The caller learns nothing failed — by design. The log is the only signal,
  // which is why an alert has to be able to match it.
  assertEquals(id, null);
  assertEquals(calls.map((c) => `${c.source}/${c.action}`), ['db/event_insert_failed']);
  assertEquals(calls[0].result, 'error');
  assertEquals(calls[0].params, { actor: 'alice.polis.pub', type: 'pub.polis.post.published' });
  assertEquals(calls[0].detail?.includes('signed_by'), true);
});

Deno.test('emitEvent - a policy outcome is also null, and says so differently', async () => {
  invalidateDSPolicies();
  setDSPolicies([]);
  const calls: string[] = [];
  const storage = storageWhoseInsert(new Error('must not be reached'));
  const cyclic: Record<string, unknown> = {};
  cyclic.self = cyclic;
  const id = await emitEvent(
    storage,
    'pub.polis.post.published',
    'alice.polis.pub',
    'alice.polis.pub',
    'sig',
    cyclic,
    (source, action) => calls.push(`${source}/${action}`),
  );
  assertEquals(id, null);
  assertEquals(calls, ['stream/event_payload_invalid']);
});

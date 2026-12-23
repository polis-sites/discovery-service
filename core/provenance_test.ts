/**
 * Every stored event records who signed it, on whose
 * behalf, and under what authority. The DS accepts and records; it never
 * rejects.
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import type { StorageAdapter, NewEventInput, CustodyGrantRow } from './storage.ts';
import type { StreamEvent } from './types.ts';
import { emitEvent, eventProvenance, invalidateDSPolicies, setDSPolicies, type LogFn } from './stream.ts';

interface Fake {
  storage: StorageAdapter;
  inserted: NewEventInput[];
  lookups: Array<[string, string]>;
}

/** A storage that only answers what emitEvent touches; anything else throws. */
function fakeStorage(grant: CustodyGrantRow | null | Error): Fake {
  const inserted: NewEventInput[] = [];
  const lookups: Array<[string, string]> = [];
  const impl: Partial<StorageAdapter> = {
    getOperatorPolicies: () => Promise.resolve([]),
    findCustodyGrant: (principal: string, agent: string) => {
      lookups.push([principal, agent]);
      return grant instanceof Error ? Promise.reject(grant) : Promise.resolve(grant);
    },
    insertEvent: (e: NewEventInput) => {
      inserted.push(e);
      const se: StreamEvent = { id: inserted.length, created_at: new Date().toISOString(), ...e };
      return Promise.resolve(se);
    },
  };
  const storage = new Proxy({} as StorageAdapter, {
    get(_t, prop: string) {
      if (prop in impl) return (impl as Record<string, unknown>)[prop];
      return () => {
        throw new Error(`storage.${prop} called but not stubbed`);
      };
    },
  });
  return { storage, inserted, lookups };
}

function recordingLog(): { log: LogFn; calls: Array<{ source: string; action: string }> } {
  const calls: Array<{ source: string; action: string }> = [];
  return { log: (source, action) => calls.push({ source, action }), calls };
}

const GRANT_URL = 'https://alice.polis.pub/content/pub.polis.core/attestation/20260914T000000Z-0123456789abcdef.json';

Deno.test('provenance — the principal signing is `self`, with no lookup', async () => {
  const f = fakeStorage(new Error('must not be consulted'));
  const p = await eventProvenance(f.storage, 'pub.polis.post.published', 'Alice.polis.pub', 'alice.polis.pub');
  assertEquals(p, { signed_by: 'alice.polis.pub', principal: 'alice.polis.pub', authority: 'self' });
  assertEquals(f.lookups.length, 0);
});

// ⚠️ This case used a `blessing.granted` event, because the DS's
// auto-bless was the one path that wrote a row signed by someone other than its
// principal. That path is gone — a blessing is now always signed by the post
// author (`self`). The case stays: a custodian signing with no grant still
// records `none`.
Deno.test('provenance — someone else signing with no grant is ACCEPTED and records `none`', async () => {
  invalidateDSPolicies();
  setDSPolicies([]);
  const f = fakeStorage(null);
  const { log, calls } = recordingLog();
  const id = await emitEvent(
    f.storage, 'pub.polis.post.republished', 'bob.polis.pub', 'polis.polis.pub', 'sig', { x: 1 }, log,
  );

  // Nothing rejected it.
  assertEquals(id, 1);
  assertEquals(f.inserted.length, 1);
  assertEquals(f.inserted[0].signed_by, 'polis.polis.pub');
  assertEquals(f.inserted[0].principal, 'bob.polis.pub');
  assertEquals(f.inserted[0].authority, 'none');
  assertEquals(f.lookups, [['bob.polis.pub', 'polis.polis.pub']]);
  // ⚠️ `none` is the common case and is not a defect: no security event.
  assertEquals(calls.filter((c) => c.source === 'security').length, 0);
});

Deno.test('provenance — `unknown` (could not look) is distinct from `none`', async () => {
  const f = fakeStorage(new Error('connection reset'));
  const { log, calls } = recordingLog();
  const p = await eventProvenance(f.storage, 't', 'bob.polis.pub', 'alice.polis.pub', log);
  assertEquals(p.authority, 'unknown');
  assertEquals(calls.some((c) => c.action === 'event_authority_unknown'), true);
});

Deno.test('provenance — a found grant is recorded by its URL', async () => {
  const f = fakeStorage({ url: GRANT_URL, withdrawn: false });
  const p = await eventProvenance(f.storage, 't', 'alice.polis.pub', 'polis.polis.pub');
  assertEquals(p.authority, GRANT_URL);
});

Deno.test('provenance — a withdrawn grant records `withdrawn` and emits a security event', async () => {
  invalidateDSPolicies();
  setDSPolicies([]);
  const f = fakeStorage({ url: GRANT_URL, withdrawn: true });
  const { log, calls } = recordingLog();
  const id = await emitEvent(f.storage, 'pub.polis.post.published', 'alice.polis.pub', 'polis.polis.pub', 'sig', {}, log);

  assertEquals(id, 1); // still accepted
  assertEquals(f.inserted[0].authority, 'withdrawn');
  assertEquals(
    calls.filter((c) => c.source === 'security').map((c) => c.action),
    ['event_authority_withdrawn'],
  );
});

Deno.test('provenance — no authority value is ever spelled "unauthorised"', async () => {
  for (const grant of [null, new Error('x'), { url: GRANT_URL, withdrawn: true }, { url: GRANT_URL, withdrawn: false }]) {
    const f = fakeStorage(grant as CustodyGrantRow | null | Error);
    const p = await eventProvenance(f.storage, 't', 'bob.polis.pub', 'alice.polis.pub');
    assertEquals(/unauthori[sz]ed/i.test(p.authority), false);
  }
});

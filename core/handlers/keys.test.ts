/**
 * Tests for the key-rotation handler's replay/backdating defence
 * and for the public key-history endpoint.
 *
 *   deno test core/handlers/keys.test.ts
 *
 * The storage adapter is faked down to the handful of methods rotateKey and
 * getDomainKeyHistory actually touch — these are handler tests, not DB tests.
 */

import { getDomainKeyHistory, rotateKey } from './keys.ts';
import type { StorageAdapter } from '../storage.ts';
import type { KeyHistoryRecord, WitnessedKeyRecord } from '../types.ts';

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(msg);
}

function ok<T>(r: T | { error: string; status: number }): T {
  if (r && typeof r === 'object' && 'error' in r) throw new Error(`unexpected error: ${(r as { error: string }).error}`);
  return r as T;
}

function record(overrides: Partial<KeyHistoryRecord>): KeyHistoryRecord {
  return {
    id: 1,
    domain: 'alice.polis.pub',
    public_key: 'ssh-ed25519 AAAAKEY0',
    valid_from: '2026-03-03T05:35:09.000Z',
    valid_until: null,
    transition_sig: null,
    created_at: '2026-03-03T05:35:09.000Z',
    updated_at: '2026-03-03T05:35:09.000Z',
    ...overrides,
  };
}

/**
 * A storage double. Unimplemented methods throw rather than returning
 * undefined, so a test that accidentally exercises an unstubbed path fails
 * loudly instead of asserting against a silent nil.
 */
function fakeStorage(over: Partial<StorageAdapter>): StorageAdapter {
  return new Proxy({} as StorageAdapter, {
    get(_t, prop: string) {
      if (prop in over) return (over as Record<string, unknown>)[prop];
      return () => {
        throw new Error(`storage.${prop} called but not stubbed`);
      };
    },
  });
}

const rotateStorage = (over: Partial<StorageAdapter> = {}) =>
  fakeStorage({
    checkRateLimit: () => Promise.resolve({ allowed: true }),
    getOperatorPolicies: () => Promise.resolve([]),
    getSiteByDomain: () => Promise.resolve({ domain: 'alice.polis.pub' }),
    getCurrentKey: () => Promise.resolve(record({})),
    keyKnownElsewhere: () => Promise.resolve(false),
    ...over,
  } as unknown as Partial<StorageAdapter>);

/** A well-formed key, so a request reaches the check each test is about. */
const NEW_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f';

const freshTimestamp = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');

// ============================================================================
// Rotation timestamp freshness
// ============================================================================

Deno.test('rotate: rejects a backdated timestamp', async () => {
  const old = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const r = await rotateKey(rotateStorage(), {
    domain: 'alice.polis.pub',
    old_key: 'ssh-ed25519 AAAAKEY0',
    new_key: NEW_KEY,
    transition_sig: 'sig',
    timestamp: old,
  });
  assert('error' in r, 'expected an error');
  if ('error' in r) {
    assert(r.status === 400, `status=${r.status}`);
    assert(r.error.includes('Invalid rotation timestamp'), r.error);
  }
});

Deno.test('rotate: rejects a future-dated timestamp', async () => {
  const future = new Date(Date.now() + 60 * 60 * 1000).toISOString();
  const r = await rotateKey(rotateStorage(), {
    domain: 'alice.polis.pub',
    old_key: 'ssh-ed25519 AAAAKEY0',
    new_key: NEW_KEY,
    transition_sig: 'sig',
    timestamp: future,
  });
  assert('error' in r && r.status === 400 && r.error.includes('timestamp'), 'expected 400 for a future timestamp');
});

Deno.test('rotate: rejects a malformed timestamp', async () => {
  const r = await rotateKey(rotateStorage(), {
    domain: 'alice.polis.pub',
    old_key: 'ssh-ed25519 AAAAKEY0',
    new_key: NEW_KEY,
    transition_sig: 'sig',
    timestamp: 'yesterday',
  });
  assert('error' in r && r.status === 400 && r.error.includes('timestamp'), 'expected 400 for a malformed timestamp');
});

Deno.test('rotate: a fresh timestamp gets past freshness to the signature check', async () => {
  // The transition_sig here is nonsense, so reaching a 401 proves freshness
  // passed and the handler moved on to verifying the signature.
  const r = await rotateKey(rotateStorage(), {
    domain: 'alice.polis.pub',
    old_key: 'ssh-ed25519 AAAAKEY0',
    new_key: NEW_KEY,
    transition_sig: 'not-a-signature',
    timestamp: freshTimestamp(),
  });
  assert('error' in r, 'expected an error');
  if ('error' in r) {
    assert(r.status === 401, `expected the signature check to reject, got ${r.status}: ${r.error}`);
  }
});

Deno.test('rotate: freshness is checked BEFORE the signature, so a stale replay never reaches verify', async () => {
  // Ordering matters: verifying first would let a captured (and therefore
  // validly signed) request burn CPU and, worse, would make the error message
  // say the signature was fine.
  const stale = new Date(Date.now() - 20 * 60 * 1000).toISOString();
  const r = await rotateKey(rotateStorage(), {
    domain: 'alice.polis.pub',
    old_key: 'ssh-ed25519 AAAAKEY0',
    new_key: NEW_KEY,
    transition_sig: 'not-a-signature',
    timestamp: stale,
  });
  assert('error' in r && r.status === 400 && r.error.includes('timestamp'), 'stale request must fail on freshness, not on signature');
});

// ============================================================================
// Key history — public, read-only
// ============================================================================

Deno.test('key history: returns the witnessed chain oldest-first', async () => {
  const rows = [
    record({ id: 1, public_key: 'K0', valid_until: '2026-09-15T10:22:03.000Z' }),
    record({
      id: 2,
      public_key: 'K1',
      valid_from: '2026-09-15T10:22:03.000Z',
      valid_until: null,
      transition_sig: 'SIG',
      created_at: '2026-09-15T10:22:04.000Z',
    }),
  ];
  const r = ok(await getDomainKeyHistory(
    fakeStorage({ getKeyHistory: () => Promise.resolve(rows) } as unknown as Partial<StorageAdapter>),
    'alice.polis.pub',
  ));
  assert(r.domain === 'alice.polis.pub', r.domain);
  assert(r.keys.length === 2, `len=${r.keys.length}`);
  assert(r.keys[0].public_key === 'K0' && r.keys[1].public_key === 'K1', 'wrong order');
  assert(r.keys[0].transition_sig === null, 'genesis must carry a null transition_sig');
  assert(r.keys[1].transition_sig === 'SIG', 'rotation must carry its transition_sig');
});

Deno.test('key history: created_at is served — it is the anti-backdating evidence', async () => {
  const rows = [record({ valid_from: '2020-01-01T00:00:00.000Z', created_at: '2026-03-03T05:35:09.000Z' })];
  const r = ok(await getDomainKeyHistory(
    fakeStorage({ getKeyHistory: () => Promise.resolve(rows) } as unknown as Partial<StorageAdapter>),
    'alice.polis.pub',
  ));
  // A site claiming valid_from in 2020 that the DS first saw in 2026 is exactly
  // the contradiction this endpoint exists to make visible.
  assert(r.keys[0].valid_from === '2020-01-01T00:00:00.000Z', 'valid_from must be served verbatim');
  assert(r.keys[0].created_at === '2026-03-03T05:35:09.000Z', 'created_at must be served');
});

Deno.test('key history: an unwitnessed domain gets an empty list, not an error', async () => {
  const r = ok(await getDomainKeyHistory(
    fakeStorage({ getKeyHistory: () => Promise.resolve([]) } as unknown as Partial<StorageAdapter>),
    'nobody.example.com',
  ));
  assert(Array.isArray(r.keys) && r.keys.length === 0, 'expected an empty keys array');
});

Deno.test('key history: the domain is lowercased before lookup and in the response', async () => {
  let asked = '';
  const r = ok(await getDomainKeyHistory(
    fakeStorage({
      getKeyHistory: (d: string) => {
        asked = d;
        return Promise.resolve([]);
      },
    } as unknown as Partial<StorageAdapter>),
    'Alice.Polis.PUB',
  ));
  assert(asked === 'alice.polis.pub', `asked=${asked}`);
  assert(r.domain === 'alice.polis.pub', r.domain);
});

Deno.test('key history: a domain that is not a hostname is refused before any lookup', async () => {
  const storage = fakeStorage({}); // any storage call throws
  for (const bad of ['a'.repeat(254), `${'a'.repeat(64)}.com`, 'alice.polis.pub/../x', 'alice polis.pub', 'alice..pub', '.alice.pub', "alice.pub'--"]) {
    const r = await getDomainKeyHistory(storage, bad);
    assert('error' in r && r.status === 400, `expected 400 for ${JSON.stringify(bad.slice(0, 40))}`);
  }
  // The longest legal name still reaches storage.
  const longest = [63, 63, 63, 61].map((n) => 'a'.repeat(n)).join('.');
  assert(longest.length === 253, `len=${longest.length}`);
  const r = ok(await getDomainKeyHistory(
    fakeStorage({ getKeyHistory: () => Promise.resolve([]) } as unknown as Partial<StorageAdapter>),
    longest,
  ));
  assert(r.keys.length === 0, 'expected an empty list');
});

Deno.test('key history: each served entry carries exactly the five public fields', async () => {
  const row: WitnessedKeyRecord = {
    public_key: 'K0',
    valid_from: '2026-03-03T05:35:09.000Z',
    valid_until: null,
    transition_sig: null,
    created_at: '2026-03-03T05:35:09.000Z',
  };
  const r = ok(await getDomainKeyHistory(
    fakeStorage({ getKeyHistory: () => Promise.resolve([{ ...row, id: 7, updated_at: 'x' }]) } as unknown as Partial<StorageAdapter>),
    'alice.polis.pub',
  ));
  assert(
    JSON.stringify(Object.keys(r.keys[0]).sort()) === JSON.stringify(['created_at', 'public_key', 'transition_sig', 'valid_from', 'valid_until']),
    Object.keys(r.keys[0]).join(','),
  );
});

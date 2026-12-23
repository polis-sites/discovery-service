/**
 * Tests for a site announcing it branched (pub.polis.site.branched).
 *
 *   deno test core/handlers/branch.test.ts
 *
 * Real Ed25519 keys and signatures; the storage adapter is faked down to the
 * methods the handler touches, and every WRITE method that is not the event
 * insert throws, so "changes nothing of the source's" is enforced by
 * construction as well as asserted.
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { ed25519 } from 'https://esm.sh/@noble/curves@1.4.0/ed25519';

import { announceBranch, buildSiteBranchedCanonicalJSON, keyAt, SITE_BRANCHED_EVENT } from './branch.ts';
import { buildKeyRotationCanonicalJSON } from './keys.ts';
import type { NewEventInput, StorageAdapter } from '../storage.ts';
import type { SiteBranchedPayload, WitnessedKeyRecord } from '../types.ts';
import { createServiceAttestation } from '../validation.ts';

function generateKey() {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  return {
    priv: btoa(String.fromCharCode(...priv)),
    pub: `ssh-ed25519 ${btoa(String.fromCharCode(
      0, 0, 0, 11, ...new TextEncoder().encode('ssh-ed25519'),
      0, 0, 0, 32, ...pub,
    ))}`,
  };
}

const SOURCE = 'vdibart.polis.pub';
const DEST = 'polis-branch.vercel.app';
const HANDOVER_AT = '2026-10-17T04:00:00Z';

function row(public_key: string, valid_from: string, valid_until: string | null = null): WitnessedKeyRecord {
  return { public_key, valid_from, valid_until, transition_sig: null, created_at: valid_from };
}

interface World {
  k1: ReturnType<typeof generateKey>;
  k2: ReturnType<typeof generateKey>;
  histories: Record<string, WitnessedKeyRecord[]>;
  registered: Set<string>;
  events: NewEventInput[];
  reads: string[];
}

function world(): World {
  const k1 = generateKey();
  const k2 = generateKey();
  return {
    k1,
    k2,
    histories: {
      [SOURCE]: [row(k1.pub, '2026-03-01T00:00:00.000Z')],
      [DEST]: [row(k2.pub, '2026-11-08T00:00:00.000Z')],
    },
    registered: new Set([SOURCE, DEST]),
    events: [],
    reads: [],
  };
}

function storageFor(w: World): StorageAdapter {
  const stubs: Record<string, unknown> = {
    checkRateLimit: () => Promise.resolve({ allowed: true, current_count: 0, limit: 50 }),
    getSiteByDomain: (d: string) => {
      w.reads.push(`site:${d}`);
      return Promise.resolve(w.registered.has(d) ? { domain: d } : null);
    },
    getCurrentKey: (d: string) => {
      const h = w.histories[d] ?? [];
      const cur = h.find((k) => k.valid_until === null);
      return Promise.resolve(cur ? { id: 1, domain: d, ...cur } : null);
    },
    getKeyHistory: (d: string) => {
      w.reads.push(`history:${d}`);
      return Promise.resolve(w.histories[d] ?? []);
    },
    getOperatorPolicies: () => Promise.resolve([]),
    findCustodyGrant: () => Promise.resolve(null),
    listEventSignatures: () => Promise.resolve(w.events.map((e) => e.signature)),
    insertEvent: (e: NewEventInput) => {
      w.events.push(e);
      return Promise.resolve({ id: w.events.length, created_at: '', ...e });
    },
  };
  return new Proxy({} as StorageAdapter, {
    get(_t, prop: string) {
      if (prop in stubs) return stubs[prop];
      return () => {
        throw new Error(`storage.${prop} called but not stubbed: the handler may only read, and insert its event`);
      };
    },
  });
}

async function announcement(w: World, over: Partial<{ handoverSigner: string; requestSigner: string; oldKey: string; newKey: string; at: string; source: string }> = {}): Promise<SiteBranchedPayload> {
  const source = over.source ?? SOURCE;
  const oldKey = over.oldKey ?? w.k1.pub;
  const newKey = over.newKey ?? w.k2.pub;
  const at = over.at ?? HANDOVER_AT;
  const transition_sig = await createServiceAttestation(
    buildKeyRotationCanonicalJSON(source, oldKey, newKey, at),
    over.handoverSigner ?? w.k1.priv,
  );
  const timestamp = new Date().toISOString();
  const signature = await createServiceAttestation(
    buildSiteBranchedCanonicalJSON(DEST, source, transition_sig, timestamp),
    over.requestSigner ?? w.k2.priv,
  );
  return { domain: DEST, source_domain: source, handover: { old_key: oldKey, new_key: newKey, timestamp: at, transition_sig }, timestamp, signature };
}

const status = (r: unknown) => (r as { status?: number }).status;

Deno.test('a valid branch announcement is accepted, with the destination as actor and the source in the payload', async () => {
  const w = world();
  const r = await announceBranch(storageFor(w), await announcement(w));
  assertEquals('error' in r, false, JSON.stringify(r));
  assertEquals(w.events.length, 1);
  const e = w.events[0];
  assertEquals(e.type, SITE_BRANCHED_EVENT);
  assertEquals(e.actor, DEST);
  assertEquals((e as unknown as { signed_by: string }).signed_by, DEST);
  assertEquals(e.payload.source_domain, SOURCE);
  assertEquals(e.payload.source_key, w.k1.pub);
  assertEquals(e.payload.new_key, w.k2.pub);
  assertEquals(e.payload.handover_valid_from, HANDOVER_AT);
});

Deno.test('accepting it only READS the source: no write but the event insert is ever called', async () => {
  const w = world();
  const before = JSON.stringify(w.histories[SOURCE]);
  const r = await announceBranch(storageFor(w), await announcement(w));
  assertEquals('error' in r, false, JSON.stringify(r));
  assertEquals(JSON.stringify(w.histories[SOURCE]), before);
  assertEquals(w.reads.includes(`history:${SOURCE}`), true);
});

Deno.test('a handover not signed by the source key is refused', async () => {
  const w = world();
  const stranger = generateKey();
  const r = await announceBranch(storageFor(w), await announcement(w, { handoverSigner: stranger.priv }));
  assertEquals(status(r), 401);
  assertEquals(w.events.length, 0);
});

Deno.test('a handover naming a key the source did not hold at that time is refused', async () => {
  const w = world();
  const stranger = generateKey();
  const r = await announceBranch(storageFor(w), await announcement(w, { oldKey: stranger.pub, handoverSigner: stranger.priv }));
  assertEquals(status(r), 409);
  // ...and a time before the source's key was witnessed.
  const r2 = await announceBranch(storageFor(w), await announcement(w, { at: '2025-01-01T00:00:00Z' }));
  assertEquals(status(r2), 409);
  assertEquals(w.events.length, 0);
});

Deno.test('a request not signed by the destination is refused', async () => {
  const w = world();
  const r = await announceBranch(storageFor(w), await announcement(w, { requestSigner: w.k1.priv }));
  assertEquals(status(r), 401);
});

Deno.test('a destination that is not registered is told to register first', async () => {
  const w = world();
  w.registered.delete(DEST);
  const r = await announceBranch(storageFor(w), await announcement(w));
  assertEquals(status(r), 404);
});

Deno.test("a handover to a key that is not the destination's first is refused", async () => {
  const w = world();
  const other = generateKey();
  const r = await announceBranch(storageFor(w), await announcement(w, { newKey: other.pub }));
  assertEquals(status(r), 409);
});

Deno.test('a destination that rotated after registering can still announce', async () => {
  const w = world();
  const k3 = generateKey();
  w.histories[DEST] = [row(w.k2.pub, '2026-11-08T00:00:00.000Z', '2026-11-08T01:00:00.000Z'), { ...row(k3.pub, '2026-11-08T01:00:00.000Z'), transition_sig: 'handed over' }];
  const r = await announceBranch(storageFor(w), await announcement(w, { requestSigner: k3.priv }));
  assertEquals('error' in r, false, JSON.stringify(r));
});

Deno.test('a source the DS never witnessed is refused', async () => {
  const w = world();
  const r = await announceBranch(storageFor(w), await announcement(w, { source: 'nobody.example' }));
  assertEquals(status(r), 404);
});

Deno.test('a stale request timestamp is refused, but an old handover is not', async () => {
  const w = world();
  const a = await announcement(w);
  a.timestamp = '2020-01-01T00:00:00Z';
  a.signature = await createServiceAttestation(buildSiteBranchedCanonicalJSON(DEST, SOURCE, a.handover.transition_sig, a.timestamp), w.k2.priv);
  assertEquals(status(await announceBranch(storageFor(w), a)), 400);
  // HANDOVER_AT is weeks before "now": accepted above, so the handover has no freshness window.
});

Deno.test('keyAt picks the key valid at the instant', () => {
  const h = [row('A', '2026-01-01T00:00:00Z', '2026-06-01T00:00:00Z'), row('B', '2026-06-01T00:00:00Z')];
  assertEquals(keyAt(h, new Date('2026-03-01T00:00:00Z'))?.public_key, 'A');
  assertEquals(keyAt(h, new Date('2026-06-01T00:00:00Z'))?.public_key, 'B');
  assertEquals(keyAt(h, new Date('2025-12-31T00:00:00Z')), null);
});

// The scan's forgery (2026-11-08): a source's RETIRED key, dated back into its
// old window, must not get a DS-witnessed descent for an unrelated domain.
Deno.test("a handover signed by a key the source has rotated away from is refused", async () => {
  const w = world();
  const k1b = generateKey();
  w.histories[SOURCE] = [row(w.k1.pub, '2026-03-01T00:00:00.000Z', '2026-10-20T00:00:00.000Z'), row(k1b.pub, '2026-10-20T00:00:00.000Z')];
  const r = await announceBranch(storageFor(w), await announcement(w));
  assertEquals(status(r), 409);
  assertEquals(w.events.length, 0);
});

Deno.test('a handover dated long before the branch registered is refused, and so is one after', async () => {
  const w = world();
  assertEquals(status(await announceBranch(storageFor(w), await announcement(w, { at: '2026-04-01T00:00:00Z' }))), 409);
  assertEquals(status(await announceBranch(storageFor(w), await announcement(w, { at: '2026-11-09T00:00:00Z' }))), 409);
  assertEquals(w.events.length, 0);
});

Deno.test('a field of the wrong type is a 400, not a crash', async () => {
  const w = world();
  const a = await announcement(w);
  (a as unknown as Record<string, unknown>).source_domain = 42;
  assertEquals(status(await announceBranch(storageFor(w), a)), 400);
});

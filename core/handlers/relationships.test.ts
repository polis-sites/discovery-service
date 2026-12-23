/**
 * The DS accepts a user agent's marker, records it,
 * checks the grant it cites, flags, never rejects, and witnesses the decision.
 *
 *   deno test --no-lock --allow-read core/handlers/relationships.test.ts
 *
 * Storage is faked down to the methods updateRelationship touches, and the post
 * author's .well-known/polis is served from a stubbed fetch.
 */

import { setOutboundStub } from '../outbound.ts';
import { assertEquals, assertNotEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { ed25519 } from 'https://esm.sh/@noble/curves@1.4.0/ed25519';

import { updateRelationship, type RelationshipUpdateInput } from './relationships.ts';
import type { StorageAdapter, NewEventInput } from '../storage.ts';
import {
  buildRelationshipCanonicalJSON,
  clearWellKnownCache,
  createServiceAttestation,
  setLogCallback,
  verifyEd25519Signature,
} from '../validation.ts';
import { setDefaultLogger } from '../stream.ts';
import { setWakeEnabled } from '../wake.ts';
import { buildWitnessCanonicalJSON, WITNESS_ACTION_RELATIONSHIP } from '../witness.ts';

function generateKey() {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  return {
    privateKeyBase64: btoa(String.fromCharCode(...priv)),
    sshPublicKey: `ssh-ed25519 ${btoa(String.fromCharCode(
      0, 0, 0, 11, ...new TextEncoder().encode('ssh-ed25519'),
      0, 0, 0, 32, ...pub,
    ))}`,
  };
}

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

const COMMENT = 'https://bob.polis.pub/content/pub.polis.core/comment/20260915/re.md';
const POST = 'https://alice.polis.pub/content/pub.polis.core/post/20260915/hello.md';
const GRANT = 'https://alice.polis.pub/content/pub.polis.core/attestation/20260915T120000Z-0123456789abcdef.json';

type Lookup = { url: string; withdrawn: boolean } | null | Error;

interface Run {
  result: Awaited<ReturnType<typeof updateRelationship>>;
  events: NewEventInput[];
  lookups: Array<[string, string]>;
  updates: string[];
  logs: Array<{ source: string; action: string; params: Record<string, unknown> }>;
}

/** Sign and submit one decision as alice (the post author). */
async function decide(opts: {
  action?: 'grant' | 'deny';
  marker?: { agent: string; grant: string };
  lookup?: Lookup;
  witness?: boolean;
  tamper?: (input: RelationshipUpdateInput) => RelationshipUpdateInput;
  insertFails?: Error;
}): Promise<Run & { ds: ReturnType<typeof generateKey> }> {
  const alice = generateKey();
  const ds = generateKey();
  const action = opts.action ?? 'grant';
  const timestamp = new Date().toISOString();
  const canonical = buildRelationshipCanonicalJSON('pub.polis.comment.blessing', COMMENT, POST, action, timestamp, opts.marker);
  let input: RelationshipUpdateInput = {
    type: 'pub.polis.comment.blessing',
    source_url: COMMENT,
    target_url: POST,
    action,
    timestamp,
    ...(opts.marker ?? {}),
    signature: await createServiceAttestation(canonical, alice.privateKeyBase64),
  };
  if (opts.tamper) input = opts.tamper(input);

  const run: Run = { result: { error: 'not run', status: 0 }, events: [], lookups: [], updates: [], logs: [] };
  const storage = fakeStorage({
    checkRateLimit: () => Promise.resolve({ allowed: true, current_count: 0, limit: 50 }),
    getRelationship: () => Promise.resolve({ status: 'pending' }),
    updateRelationshipStatus: (_t: string, _s: string, _g: string, status: string) => {
      run.updates.push(status);
      return Promise.resolve({ status });
    },
    findAgentGrant: (principal: string, url: string) => {
      run.lookups.push([principal, url]);
      const l = opts.lookup === undefined ? { url, withdrawn: false } : opts.lookup;
      return l instanceof Error ? Promise.reject(l) : Promise.resolve(l);
    },
    getOperatorPolicies: () => Promise.resolve([]),
    insertEvent: (e: NewEventInput) => {
      if (opts.insertFails) return Promise.reject(opts.insertFails);
      run.events.push(e);
      return Promise.resolve({ id: run.events.length, created_at: '', ...e });
    },
  } as unknown as Partial<StorageAdapter>);

  clearWellKnownCache();
  setWakeEnabled(false);
  setLogCallback((source, action, params) => run.logs.push({ source, action, params }));
  setOutboundStub(() =>
    Promise.resolve(new Response(JSON.stringify({ public_key: alice.sshPublicKey }), { status: 200 }))
  );
  try {
    run.result = opts.witness === false
      ? await updateRelationship(storage, input)
      : await updateRelationship(storage, input, undefined, ds.privateKeyBase64, 'ds-test', 'https://ds.example');
  } finally {
    setOutboundStub(null);
    setWakeEnabled(true);
    setLogCallback(() => {});
    clearWellKnownCache();
  }
  return { ...run, ds };
}

const ROSIE = { agent: 'rosie', grant: GRANT };

Deno.test('a stream insert failure is logged and the decision still succeeds (C10)', async () => {
  const logs: Array<{ source: string; action: string }> = [];
  setDefaultLogger((source, action) => logs.push({ source, action }));
  try {
    const run = await decide({ insertFails: new Error('column "signed_by" does not exist') });
    // The blessing was decided and recorded; only its announcement was lost.
    assertEquals('error' in run.result, false);
    assertEquals(run.updates, ['granted']);
    assertEquals(logs.filter((l) => l.source === 'db').map((l) => l.action), ['event_insert_failed']);
  } finally {
    setDefaultLogger(() => {});
  }
});

// ============================================================================
// PARITY — the DS verifies what the Go client signs (delegation.md §5.1)
// ============================================================================

Deno.test('marker parity — the DS verifies Go-signed requests, marked and unmarked', async () => {
  const fixture = JSON.parse(await Deno.readTextFile(new URL('../contract-fixtures/relationship-signature.json', import.meta.url)));
  assertEquals(fixture.cases.length, 2);
  for (const c of fixture.cases) {
    const r = c.request;
    const marker = r.agent ? { agent: r.agent, grant: r.grant } : undefined;
    const rebuilt = buildRelationshipCanonicalJSON(r.type, r.source_url, r.target_url, r.action, r.timestamp, marker);
    assertEquals(rebuilt, c.canonical, `${c.name}: the DS rebuilds the Go client's exact bytes`);
    assertEquals(await verifyEd25519Signature(rebuilt, c.signature, fixture.public_key), true, `${c.name}: verifies`);
  }
});

Deno.test('marker parity — the marker is inside the signature, and the five-field bytes never moved', async () => {
  const fixture = JSON.parse(await Deno.readTextFile(new URL('../contract-fixtures/relationship-signature.json', import.meta.url)));
  const [unmarked, marked] = fixture.cases;
  assertEquals(
    unmarked.canonical,
    '{"type":"pub.polis.comment.blessing","source_url":"https://bob.example/c.md","target_url":"https://alice.example/p.md","action":"grant","timestamp":"2026-09-15T12:00:00Z"}',
  );
  const r = marked.request;
  const stripped = buildRelationshipCanonicalJSON(r.type, r.source_url, r.target_url, r.action, r.timestamp);
  assertEquals(await verifyEd25519Signature(stripped, marked.signature, fixture.public_key), false, 'a marked signature must not verify without its marker');
});

// ============================================================================
// ACCEPT, RECORD, CHECK, FLAG — never reject
// ============================================================================

Deno.test('a marked decision citing a LIVE grant is accepted and recorded with its marker', async () => {
  const run = await decide({ marker: ROSIE });
  if ('error' in run.result) throw new Error(run.result.error);
  assertEquals(run.result.status, 'granted');
  assertEquals(run.result.grant_state, 'live');
  assertEquals(run.lookups, [['alice.polis.pub', GRANT]], 'checked against the post author as issuer');
  const e = run.events[0];
  assertEquals(e.type, 'pub.polis.comment.blessing.granted');
  assertEquals([e.payload.agent, e.payload.grant, e.payload.grant_state], ['rosie', GRANT, 'live']);
  // The provenance is unchanged: the post author signed it.
  assertEquals([e.signed_by, e.principal, e.authority], ['alice.polis.pub', 'alice.polis.pub', 'self']);
  assertEquals(run.logs.filter((l) => l.action.startsWith('agent_grant_')).length, 0);
});

Deno.test('a marked decision citing a WITHDRAWN grant is accepted, recorded, and flagged on the security stream', async () => {
  for (const action of ['grant', 'deny'] as const) {
    const run = await decide({ action, marker: ROSIE, lookup: { url: GRANT, withdrawn: true } });
    if ('error' in run.result) throw new Error(run.result.error);
    assertEquals(run.result.status, action === 'grant' ? 'granted' : 'denied', 'never rejected');
    assertEquals(run.updates.length, 1);
    assertEquals(run.events[0].payload.grant_state, 'withdrawn');
    const flags = run.logs.filter((l) => l.action.startsWith('agent_grant_'));
    assertEquals(flags.map((l) => [l.source, l.action]), [['security', 'agent_grant_withdrawn']]);
    assertEquals(flags[0].params.grant, GRANT);
  }
});

Deno.test('a marked decision citing a grant the DS cannot find is accepted, recorded, and logged on api', async () => {
  const run = await decide({ marker: ROSIE, lookup: null });
  if ('error' in run.result) throw new Error(run.result.error);
  assertEquals(run.result.status, 'granted');
  assertEquals(run.events[0].payload.grant_state, 'not-found');
  assertEquals(run.logs.filter((l) => l.action.startsWith('agent_grant_')).map((l) => [l.source, l.action]), [['api', 'agent_grant_not_found']]);
});

Deno.test('a marked decision whose grant lookup fails is accepted and records `unknown`, never `not-found`', async () => {
  const run = await decide({ marker: ROSIE, lookup: new Error('connection reset') });
  if ('error' in run.result) throw new Error(run.result.error);
  assertEquals(run.result.status, 'granted');
  assertEquals(run.events[0].payload.grant_state, 'unknown');
  assertEquals(run.logs.some((l) => l.action === 'agent_grant_not_found'), false);
  assertEquals(run.logs.some((l) => l.action === 'agent_grant_withdrawn'), false);
});

Deno.test('grant_state is a fact, never a verdict — no value is spelled invalid, unauthorised or misleading', async () => {
  for (const lookup of [{ url: GRANT, withdrawn: false }, { url: GRANT, withdrawn: true }, null, new Error('x')] as Lookup[]) {
    const run = await decide({ marker: ROSIE, lookup });
    const s = JSON.stringify(run.events) + JSON.stringify(run.result);
    for (const verdict of ['invalid', 'unauthori', 'misleading']) {
      assertEquals(s.includes(verdict), false, `${verdict} in ${s}`);
    }
  }
});

Deno.test('an UNMARKED decision (the user by hand) carries no marker facts and looks nothing up', async () => {
  const run = await decide({});
  if ('error' in run.result) throw new Error(run.result.error);
  assertEquals(run.result.status, 'granted');
  assertEquals('grant_state' in run.result, false);
  assertEquals(run.lookups.length, 0);
  for (const k of ['agent', 'grant', 'grant_state']) assertEquals(k in run.events[0].payload, false, k);
});

Deno.test('a marker added after signing does not verify, and one stripped after signing does not either', async () => {
  const added = await decide({ tamper: (i) => ({ ...i, ...ROSIE }) });
  assertEquals('error' in added.result && added.result.status, 401);
  const stripped = await decide({ marker: ROSIE, tamper: ({ agent: _a, grant: _g, ...rest }) => rest });
  assertEquals('error' in stripped.result && stripped.result.status, 401);
  assertEquals(added.updates.length + stripped.updates.length, 0);
});

Deno.test('a half marker is malformed and refused with 400 before anything is looked up', async () => {
  for (const tamper of [
    (i: RelationshipUpdateInput) => ({ ...i, agent: 'rosie' }),
    (i: RelationshipUpdateInput) => ({ ...i, grant: GRANT }),
    (i: RelationshipUpdateInput) => ({ ...i, agent: 'rosie', grant: 'http://alice.polis.pub/g.json' }),
  ]) {
    const run = await decide({ tamper });
    assertEquals('error' in run.result && run.result.status, 400);
    assertEquals(run.lookups.length + run.updates.length, 0);
  }
});

// ============================================================================
// The decision is witnessed
// ============================================================================

Deno.test('the relationship decision is witnessed, the witness verifies, and the event carries it', async () => {
  const run = await decide({ marker: ROSIE });
  if ('error' in run.result) throw new Error(run.result.error);
  const w = run.result.witness!;
  assertEquals(w.action, WITNESS_ACTION_RELATIONSHIP);
  assertEquals([w.source_url, w.target_url, w.decision, w.actor], [COMMENT, POST, 'grant', 'alice.polis.pub']);
  assertEquals([w.agent, w.grant, w.grant_state], ['rosie', GRANT, 'live']);
  assertEquals(w.ds, 'https://ds.example');
  assertEquals(await verifyEd25519Signature(buildWitnessCanonicalJSON(w), w.signature, run.ds.sshPublicKey), true);
  assertEquals(run.events[0].payload.witness, w);

  for (const [field, value] of [['decision', 'deny'], ['grant_state', 'withdrawn'], ['grant', 'https://mallory.example/g.json'], ['source_url', 'https://mallory.example/c.md']]) {
    const moved = { ...w, [field]: value };
    assertEquals(await verifyEd25519Signature(buildWitnessCanonicalJSON(moved), moved.signature, run.ds.sshPublicKey), false, `changing ${field} must break the witness`);
  }
});

Deno.test('an unmarked decision is witnessed without marker fields', async () => {
  const run = await decide({ action: 'deny' });
  if ('error' in run.result) throw new Error(run.result.error);
  const w = run.result.witness!;
  assertEquals(w.decision, 'deny');
  for (const k of ['agent', 'grant', 'grant_state']) assertEquals(k in w, false, k);
  assertEquals(await verifyEd25519Signature(buildWitnessCanonicalJSON(w), w.signature, run.ds.sshPublicKey), true);
});

Deno.test('a DS that cannot witness still records the decision (evidence, never a gate)', async () => {
  const run = await decide({ marker: ROSIE, witness: false });
  if ('error' in run.result) throw new Error(run.result.error);
  assertEquals(run.result.status, 'granted');
  assertEquals('witness' in run.result, false);
  assertNotEquals(run.events.length, 0);
  assertEquals('witness' in run.events[0].payload, false);
});

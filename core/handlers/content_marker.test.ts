/**
 * A user agent's marker on content requests (delegation.md §7): a content
 * registration (which is also a comment's blessing request) and an unpublish.
 *
 *   deno test --no-lock --allow-read core/handlers/content_marker.test.ts
 *
 * The rules are the relationship request's: the marker is inside the signed
 * bytes, appended after the existing fields only when both halves are present;
 * a half marker is refused; the cited grant is checked and recorded, and never
 * a reason to refuse.
 */

import { setOutboundStub } from '../outbound.ts';
import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { ed25519 } from 'https://esm.sh/@noble/curves@1.4.0/ed25519';

import { registerContent, unpublishContent } from './content.ts';
import type { NewEventInput, StorageAdapter } from '../storage.ts';
import type { ContentRegisterPayload } from '../types.ts';
import {
  buildContentUnregisterCanonicalJSON,
  clearWellKnownCache,
  contentRegisterCanonical,
  createServiceAttestation,
  verifyEd25519Signature,
} from '../validation.ts';
import { setWakeEnabled } from '../wake.ts';

const FIXTURE = new URL('../contract-fixtures/content-marker-signature.json', import.meta.url);
const GRANT = 'https://alice.polis.pub/content/pub.polis.core/attestation/g.json';
const MARK = { agent: 'Claude Code', grant: GRANT };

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

function fakeStorage(over: Record<string, unknown>): StorageAdapter {
  // What every event's policy check and provenance read (stream.ts emitEvent).
  over = { getOperatorPolicies: () => Promise.resolve([]), findCustodyGrant: () => Promise.resolve(null), ...over };
  return new Proxy({} as StorageAdapter, {
    get(_t, prop: string) {
      if (prop in over) return over[prop];
      return () => {
        throw new Error(`storage.${prop} called but not stubbed`);
      };
    },
  });
}

async function withKey(publicKey: string, fn: () => Promise<void>): Promise<void> {
  clearWellKnownCache();
  setWakeEnabled(false);
  setOutboundStub((input: string) => {
    const url = input;
    if (url.endsWith('/.well-known/polis')) {
      return Promise.resolve(new Response(JSON.stringify({ public_key: publicKey }), { status: 200 }));
    }
    return Promise.resolve(new Response('not found', { status: 404 }));
  });
  try {
    await fn();
  } finally {
    setOutboundStub(null);
    setWakeEnabled(true);
    clearWellKnownCache();
  }
}

// ============================================================================
// The bytes: the DS rebuilds the Go client's exactly
// ============================================================================

Deno.test('content marker parity — the DS verifies Go-signed requests, marked and unmarked', async () => {
  const fixture = JSON.parse(await Deno.readTextFile(FIXTURE));
  assertEquals(fixture.cases.length, 4);
  for (const c of fixture.cases) {
    const r = c.request;
    const marker = r.agent ? { agent: r.agent, grant: r.grant } : undefined;
    const rebuilt = c.kind === 'register'
      ? JSON.stringify(contentRegisterCanonical({ type: r.type, url: r.url, version: r.version, author: r.author, metadata: r.metadata }, marker))
      : buildContentUnregisterCanonicalJSON(r.type, r.url, r.timestamp, marker);
    assertEquals(rebuilt, c.canonical, `${c.name}: the DS rebuilds the Go client's exact bytes`);
    assertEquals(await verifyEd25519Signature(rebuilt, c.signature, fixture.public_key), true, `${c.name}: verifies`);
  }
});

Deno.test('content marker parity — the marker is inside the signature, and unmarked bytes never moved', async () => {
  const fixture = JSON.parse(await Deno.readTextFile(FIXTURE));
  const byName = Object.fromEntries(fixture.cases.map((c: { name: string }) => [c.name, c]));
  assertEquals(
    byName.unpublish_unmarked.canonical,
    '{"type":"pub.polis.post","url":"https://alice.example/content/pub.polis.core/post/20261122/hello.md","timestamp":"2026-11-22T12:00:00Z"}',
  );
  for (const name of ['register_marked', 'unpublish_marked']) {
    const c = byName[name];
    const r = c.request;
    const stripped = c.kind === 'register'
      ? JSON.stringify(contentRegisterCanonical({ type: r.type, url: r.url, version: r.version, author: r.author, metadata: r.metadata }))
      : buildContentUnregisterCanonicalJSON(r.type, r.url, r.timestamp);
    assertEquals(await verifyEd25519Signature(stripped, c.signature, fixture.public_key), false, `${name}: must not verify without its marker`);
  }
});

// ============================================================================
// Registration: accept, record, check, flag — never reject
// ============================================================================

const COMMENT = 'https://alice.polis.pub/content/pub.polis.core/comment/20261122/c.md';
const POST = 'https://dana.polis.pub/content/pub.polis.core/post/20261122/p.md';

// sign: the marker the signature covers; null signs the unmarked bytes while
// the request still carries `marker`.
async function signedComment(
  priv: string,
  marker?: { agent: string; grant: string },
  sign: { agent: string; grant: string } | null | undefined = marker,
): Promise<ContentRegisterPayload> {
  const metadata = { in_reply_to: POST, root_post: POST, timestamp: '2026-11-22T12:00:00Z' };
  const base = { type: 'pub.polis.comment', url: COMMENT, version: `sha256:${'c'.repeat(64)}`, author: 'alice.polis.pub', metadata };
  const canonical = JSON.stringify(contentRegisterCanonical(base, sign ?? undefined));
  return { ...base, ...(marker ?? {}), signature: await createServiceAttestation(canonical, priv) } as ContentRegisterPayload;
}

function registrationStorage(events: NewEventInput[], grant: { withdrawn: boolean } | null, lookups: string[][]): StorageAdapter {
  return fakeStorage({
    checkRateLimit: () => Promise.resolve({ allowed: true, current_count: 0, limit: 50 }),
    checkContentQuota: () => Promise.resolve({ allowed: true, current_count: 0, limit: 50 }),
    getSiteByDomain: (domain: string) => Promise.resolve({ domain }),
    getCurrentKey: () => Promise.resolve({ id: 1 }),
    getContentByTypeAndUrl: () => Promise.resolve(null),
    getContentRegistrationState: () => Promise.resolve(null),
    listRegistrationSignatures: () => Promise.resolve([]),
    upsertContent: () => Promise.resolve({}),
    getRelationship: () => Promise.resolve(null),
    upsertRelationship: () => Promise.resolve({}),
    findAgentGrant: (principal: string, url: string) => {
      lookups.push([principal, url]);
      return Promise.resolve(grant);
    },
    insertEvent: (e: NewEventInput) => {
      events.push(e);
      return Promise.resolve({ id: events.length, created_at: '', ...e });
    },
  });
}

for (const [name, grant, state] of [
  ['a live grant', { withdrawn: false }, 'live'],
  ['a withdrawn grant', { withdrawn: true }, 'withdrawn'],
  ['a grant not yet registered', null, 'not-found'],
] as const) {
  Deno.test(`a marked comment registration citing ${name} is accepted, and both events carry the marker`, async () => {
    const key = generateKey();
    const events: NewEventInput[] = [];
    const lookups: string[][] = [];
    await withKey(key.sshPublicKey, async () => {
      const res = await registerContent(registrationStorage(events, grant, lookups), await signedComment(key.privateKeyBase64, MARK));
      if ('error' in res) throw new Error(res.error);
      assertEquals(res.grant_state, state);
    });
    assertEquals(lookups, [['alice.polis.pub', GRANT]], 'checked against the acting site as the grant\'s issuer');
    assertEquals(events.map((e) => e.type).sort(), ['pub.polis.comment.blessing.requested', 'pub.polis.comment.published']);
    for (const e of events) {
      const p = e.payload as Record<string, unknown>;
      assertEquals([p.agent, p.grant, p.grant_state], ['Claude Code', GRANT, state], e.type);
    }
  });
}

Deno.test('an unmarked registration is verified over the old bytes and records no marker', async () => {
  const key = generateKey();
  const events: NewEventInput[] = [];
  await withKey(key.sshPublicKey, async () => {
    const res = await registerContent(registrationStorage(events, null, []), await signedComment(key.privateKeyBase64));
    if ('error' in res) throw new Error(res.error);
    assertEquals(res.grant_state, undefined);
  });
  assertEquals(events.length, 2, 'both events were emitted');
  for (const e of events) assertEquals((e.payload as Record<string, unknown>).agent, undefined);
});

Deno.test('a marker sent but not signed fails verification; half a marker is refused', async () => {
  const key = generateKey();
  await withKey(key.sshPublicKey, async () => {
    // Signed over the unmarked bytes, sent with a marker: the DS rebuilds the marked bytes.
    const unsigned = await signedComment(key.privateKeyBase64, MARK, null);
    const res = await registerContent(registrationStorage([], null, []), unsigned);
    assertEquals('error' in res && res.status, 401);
    const half = { ...(await signedComment(key.privateKeyBase64)), agent: 'Claude Code' };
    const res2 = await registerContent(registrationStorage([], null, []), half as ContentRegisterPayload);
    assertEquals('error' in res2 && [res2.status, res2.error], [400, 'an agent marker needs both agent and grant']);
  });
});

// ============================================================================
// Unpublish
// ============================================================================

Deno.test('a marked unpublish is verified over its marked bytes and recorded', async () => {
  const key = generateKey();
  const events: NewEventInput[] = [];
  const url = 'https://alice.polis.pub/content/pub.polis.core/post/20261122/p.md';
  const timestamp = new Date().toISOString();
  const storage = fakeStorage({
    checkRateLimit: () => Promise.resolve({ allowed: true, current_count: 0, limit: 50 }),
    getContentByTypeAndUrl: () => Promise.resolve({ status: 'active', metadata: {} }),
    unpublishContent: () => Promise.resolve(true),
    orphanBlessingsForPost: () => Promise.resolve({ orphaned: 0, denied: 0 }),
    findAgentGrant: () => Promise.resolve({ withdrawn: false }),
    insertEvent: (e: NewEventInput) => {
      events.push(e);
      return Promise.resolve({ id: 1, created_at: '', ...e });
    },
  });
  await withKey(key.sshPublicKey, async () => {
    const canonical = buildContentUnregisterCanonicalJSON('pub.polis.post', url, timestamp, MARK);
    const signature = await createServiceAttestation(canonical, key.privateKeyBase64);
    const res = await unpublishContent(storage, { type: 'pub.polis.post', url, timestamp, signature, ...MARK });
    if ('error' in res) throw new Error(res.error);
    assertEquals(res.grant_state, 'live');
  });
  const p = events[0].payload as Record<string, unknown>;
  assertEquals([events[0].type, p.agent, p.grant, p.grant_state], ['pub.polis.post.unpublished', 'Claude Code', GRANT, 'live']);
});

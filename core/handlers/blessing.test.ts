/**
 * What the DS does with a comment's blessing request.
 *
 *   deno test --no-lock --allow-read core/handlers/blessing.test.ts
 *
 * handleCommentBlessing had no direct test. This file was added BEFORE the
 * DS's auto-blessing was removed (a0e753f4, which pinned the DS granting and
 * signing on a bless match) and flipped by the removal: registration now
 * records a pending request and decides nothing for the post author.
 *
 * Storage is faked down to the methods the handler touches, and every network
 * read is served from a stubbed fetch that records what was asked for.
 */

import { setOutboundStub } from '../outbound.ts';
import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { ed25519 } from 'https://esm.sh/@noble/curves@1.4.0/ed25519';

import { registerContent } from './content.ts';
import type { StorageAdapter, NewEventInput, NewRelationshipInput } from '../storage.ts';
import type { ContentRegisterPayload, RelationshipRecord } from '../types.ts';
import { evaluateAsync } from '../policy.ts';
import { buildContentCanonicalJSON, clearWellKnownCache, createServiceAttestation } from '../validation.ts';
import { setWakeEnabled } from '../wake.ts';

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

/**
 * Serve every site's .well-known/polis with `publicKey`, and the post author's
 * published rules. Anything else is a 404. Returns every URL fetched.
 */
async function withNetwork(publicKey: string, rules: string[], fn: () => Promise<void>): Promise<string[]> {
  const fetched: string[] = [];
  clearWellKnownCache();
  setWakeEnabled(false);
  setOutboundStub((input: string) => {
    const url = input;
    fetched.push(url);
    if (url.endsWith('/.well-known/polis')) {
      return Promise.resolve(new Response(JSON.stringify({ public_key: publicKey }), { status: 200 }));
    }
    if (url.endsWith('/policies/rules.jsonl')) {
      const body = [JSON.stringify({ version: 2 }), ...rules.map((policy) => JSON.stringify({ active: true, policy }))].join('\n');
      return Promise.resolve(new Response(body, { status: 200 }));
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
  return fetched;
}

interface CommentShape {
  comment_url: string;
  in_reply_to: string;
  root_post: string;
}

async function signedComment(privateKeyBase64: string, c: CommentShape): Promise<ContentRegisterPayload> {
  const author = new URL(c.comment_url).host;
  const metadata = { in_reply_to: c.in_reply_to, root_post: c.root_post, timestamp: '2026-09-15T12:00:00Z' };
  const payload = { type: 'pub.polis.comment', url: c.comment_url, version: `sha256:${'c'.repeat(64)}`, author, metadata };
  const canonical = buildContentCanonicalJSON(payload.type, payload.url, payload.version, payload.author, metadata);
  return { ...payload, signature: await createServiceAttestation(canonical, privateKeyBase64) } as ContentRegisterPayload;
}

interface Recorded {
  relationships: NewRelationshipInput[];
  events: NewEventInput[];
}

function blessingStorage(publicKey: string, rec: Recorded, existing?: RelationshipRecord): StorageAdapter {
  return fakeStorage({
    checkRateLimit: () => Promise.resolve({ allowed: true, current_count: 0, limit: 50 }),
    checkContentQuota: () => Promise.resolve({ allowed: true, current_count: 0, limit: 50 }),
    getSiteByDomain: (domain: string) => Promise.resolve({ domain }),
    getCurrentKey: () => Promise.resolve({ id: 1, public_key: publicKey }),
    getContentByTypeAndUrl: () => Promise.resolve(null),
    getContentRegistrationState: () => Promise.resolve(null),
    listRegistrationSignatures: () => Promise.resolve([]),
    upsertContent: () => Promise.resolve({}),
    getRelationship: () => Promise.resolve(existing ?? null),
    upsertRelationship: (r: NewRelationshipInput) => {
      rec.relationships.push(r);
      return Promise.resolve({});
    },
    getOperatorPolicies: () => Promise.resolve([]),
    findCustodyGrant: () => Promise.resolve(null),
    insertEvent: (e: NewEventInput) => {
      rec.events.push(e);
      return Promise.resolve({ id: rec.events.length, created_at: '', ...e });
    },
  } as unknown as Partial<StorageAdapter>);
}

const DANA_POST = 'https://dana.polis.pub/content/pub.polis.core/post/20260915/hello.md';
const BOB_ON_DANA: CommentShape = {
  comment_url: 'https://bob.polis.pub/content/pub.polis.core/comment/20260915/re.md',
  in_reply_to: DANA_POST,
  root_post: DANA_POST,
};

async function register(rules: string[], shape: CommentShape, existing?: RelationshipRecord) {
  const bob = generateKey();
  const ds = generateKey();
  const rec: Recorded = { relationships: [], events: [] };
  let result: Awaited<ReturnType<typeof registerContent>> | undefined;
  const fetched = await withNetwork(bob.sshPublicKey, rules, async () => {
    result = await registerContent(
      blessingStorage(bob.sshPublicKey, rec, existing),
      await signedComment(bob.privateKeyBase64, shape),
      undefined,
      ds.privateKeyBase64,
      'ds-test',
      'https://ds.example',
    );
  });
  if (!result || 'error' in result) throw new Error(result ? result.error : 'no result');
  return { status: result.relationship_status, rec, fetched };
}

// ============================================================================
// The DS records the request and decides nothing for the post author.
// ============================================================================

Deno.test('handleCommentBlessing — a bless-matching policy is PENDING: the DS decides and signs nothing', async () => {
  for (const rule of [
    'bless pub.polis.comment from all',
    'bless pub.polis.comment from self',
    'bless pub.polis.comment from thread-blessed',
    'emit pub.polis.comment.blessing from all', // legacy grammar
    'allow pub.polis.comment.blessing from all', // legacy grammar
  ]) {
    const { status, rec, fetched } = await register([rule], BOB_ON_DANA);
    assertEquals(status, 'pending', rule);
    assertEquals(rec.relationships.length, 1, rule);
    assertEquals(rec.relationships[0].status, 'pending', rule);
    assertEquals(rec.relationships[0].signature, null, `${rule}: the DS signs no decision`);
    assertEquals('auto_blessed' in rec.relationships[0].metadata, false, rule);
    assertEquals(rec.events.some((e) => e.type === 'pub.polis.comment.blessing.granted'), false, rule);
    assertEquals(JSON.stringify(rec.events).includes('ds_attestation'), false, rule);
    const requested = rec.events.find((e) => e.type === 'pub.polis.comment.blessing.requested');
    assertEquals(requested?.payload.target_domain, 'dana.polis.pub', `${rule}: the post author is still told`);
    // Not evaluated at all: the post author's rules are never read.
    assertEquals(fetched.some((u) => u.includes('dana.polis.pub')), false, `${rule}: fetched ${fetched}`);
  }
});

Deno.test('handleCommentBlessing — a re-registration reports an earlier decision without rewriting it', async () => {
  for (const earlier of ['granted', 'denied']) {
    const existing = { status: earlier } as RelationshipRecord;
    const { status, rec } = await register([], BOB_ON_DANA, existing);
    assertEquals(status, earlier);
    assertEquals(rec.relationships.length, 0, `a ${earlier} row is not rewritten`);
  }
});

Deno.test('handleCommentBlessing — an orphaned or pending row is requested again, as pending', async () => {
  for (const earlier of ['orphaned', 'pending']) {
    const { status, rec } = await register([], BOB_ON_DANA, { status: earlier } as RelationshipRecord);
    assertEquals(status, 'pending', earlier);
    assertEquals(rec.relationships[0].status, 'pending', earlier);
  }
});

// ============================================================================
// PARITY — the shared fixture. Before the removal (a0e753f4) the DS granted
// every `bless` case at registration. Now every case is pending at the DS, and
// the post author's instance decides it (webapp rosie_thread_test.go).
// ============================================================================

Deno.test('thread-blessed parity fixture — every case is pending at the DS now', async () => {
  const fixture = JSON.parse(await Deno.readTextFile(new URL('../contract-fixtures/thread-blessed-parity.json', import.meta.url)));
  for (const c of fixture.cases) {
    const { status } = await register(fixture.rules, c);
    assertEquals(status, 'pending', c.name);
  }
});

Deno.test('thread-blessed parity fixture — `expect` is what the removed DS evaluation computed', async () => {
  // The same evaluator and the same thread question the DS asked
  // (hasGrantedBlessingOnThread: a granted comment by this author with this
  // root_post), so the fixture's expectations are anchored to the old behaviour
  // rather than to the instance code they are used to test.
  const fixture = JSON.parse(await Deno.readTextFile(new URL('../contract-fixtures/thread-blessed-parity.json', import.meta.url)));
  for (const c of fixture.cases) {
    const result = await evaluateAsync(
      fixture.rules.map((policy: string) => ({ active: true, policy })),
      { type: 'pub.polis.comment.blessing', actorDomain: c.comment_author },
      {
        myDomain: fixture.post_author,
        isThreadBlessed: (domain: string) => Promise.resolve(
          c.prior_blessed.some((p: CommentShape) => new URL(p.comment_url).host === domain && p.root_post === c.root_post),
        ),
      },
    );
    assertEquals(result.decision, c.expect, c.name);
  }
});
